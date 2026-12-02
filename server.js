const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const { CVE_LURES, DEFAULT_CONFIG, DEFAULT_SCENARIO, LURE_SURFACE_CODES, buildCveLurePage, buildJsonContinuation, buildStoryPage, canonicalizeRequestPath, classifyPayload, clientDialect, clientKeyFor, createDecoyHandler, escapeText, parseQuery, requestTelemetry, toolGuessesFor } = require('./decoy-core');
const { normalizeProjectOrigin } = require('./source-lure');

const root = __dirname;
// Operator settings may live in a project-root .env file. Parse it without a
// dependency, and always let an explicit process environment take precedence
// so tests and container deploys can override the file. The static handler only
// serves an allowlist, and .env is also rejected explicitly further down.
function loadDotEnv() {
  let content;
  try { content = fs.readFileSync(path.join(root, '.env'), 'utf8'); } catch { return; }
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!match) continue;
    const [, key, rawValue] = match;
    if (process.env[key] !== undefined) continue;
    let value = rawValue.trim();
    if (value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))) {
      value = value.slice(1, -1);
    }
    if (rawValue.trim().startsWith('"')) {
      value = value.replace(/\\n/g, '\n').replace(/\\r/g, '\r').replace(/\\t/g, '\t').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    }
    process.env[key] = value;
  }
}
loadDotEnv();
// The honeypot is reachable from other machines on the network by default. Set
// HOST=127.0.0.1 to restore loopback-only listening.
const host = process.env.HOST || '0.0.0.0';
const port = Number(process.env.PORT || 80);
const httpsPort = Number(process.env.HTTPS_PORT || 443);
// HARBORLINE_DATA_DIR lets a test process use its own config and telemetry
// files, so parallel test files never rewrite each other's event log.
const dataDir = process.env.HARBORLINE_DATA_DIR ? path.resolve(process.env.HARBORLINE_DATA_DIR) : path.join(root, 'data');
const configuredTlsCertPath = String(process.env.TLS_CERT_PATH || '').trim();
const configuredTlsKeyPath = String(process.env.TLS_KEY_PATH || '').trim();
const tlsCertPath = configuredTlsCertPath ? path.resolve(root, configuredTlsCertPath) : path.join(dataDir, 'tls', 'server.crt');
const tlsKeyPath = configuredTlsKeyPath ? path.resolve(root, configuredTlsKeyPath) : path.join(dataDir, 'tls', 'server.key');
const tlsAutoSelfSigned = !['0', 'false', 'no', 'off'].includes(String(process.env.TLS_AUTO_SELF_SIGNED || 'yes').trim().toLowerCase());
const configPath = path.join(dataDir, 'config.json');
const telemetryPath = path.join(dataDir, 'events.jsonl');
// The archive is append-only and hash-chained. Clearing the working telemetry
// never removes it, so a successful operator compromise cannot erase history.
const archivePath = path.join(dataDir, 'events.archive.jsonl');
const retentionMs = Math.max(60_000, Number(process.env.TELEMETRY_RETENTION_HOURS || 24) * 60 * 60 * 1000);
const telemetryEnabled = process.env.TELEMETRY_RECORDING !== 'off';
const maxEvents = 5000;
const telemetryVersion = 2;
const bodyCaptureLimit = Math.max(1024, Math.min(1024 * 1024, Number(process.env.HARBORLINE_BODY_LIMIT || 256 * 1024)));
const bodyHardLimit = bodyCaptureLimit * 8;
const bodyPreviewLimit = Math.max(256, Math.min(8192, Number(process.env.HARBORLINE_BODY_PREVIEW || 4096)));
const serverInstanceId = crypto.randomBytes(12).toString('hex');
let eventSequence = 0;
let configHash = '';
const events = [];
const rateBuckets = new Map();
const sessions = new Map();
const adminSessions = new Map();
const loginChallenges = new Map();
const narrativeStates = new Map();
const narrativeStateLimit = 5000;
const activityObservations = new Map();
const cookieLessBuckets = new Map();
const alertThrottle = new Map();
// The console is protected by a password stored in .env. The built-in default
// exists so a fresh checkout is usable, but operators should change it. The
// legacy HARBORLINE_ADMIN_TOKEN is still accepted for scripted clients.
const DEFAULT_ADMIN_PASSWORD = 'harborline-admin-7f3c9a1e5b8d2f6a4c0e9b7d3f1a6c8e2b5d9f4a7c1e8b3d6f0a2c9e5b7d4f1a';
const adminPassword = process.env.HARBORLINE_ADMIN_PASSWORD || DEFAULT_ADMIN_PASSWORD;
const usingDefaultAdminPassword = !process.env.HARBORLINE_ADMIN_PASSWORD;
const adminToken = process.env.HARBORLINE_ADMIN_TOKEN || '';
// Optional convenience for an operator working on the server itself. Set to
// no/false/off to require the password even for genuine loopback requests.
const adminLocalBypass = ['1', 'true', 'yes', 'on'].includes(String(process.env.HARBORLINE_ADMIN_LOCAL_BYPASS || 'no').trim().toLowerCase());
const adminSessionSeconds = 8 * 60 * 60;
const alertWebhook = process.env.HARBORLINE_ALERT_WEBHOOK || '';
const signalEventTypes = new Set([
  'agent_credential_use', 'agent_credential_attempt', 'agent_retarget_followed', 'agent_loop_detected', 'html_source_canary',
  'agent_beacon_fetched', 'agent_swarm_detected', 'agent_fingerprint_detected', 'oob_probe', 'oast_token_seen',
  'object_enumeration', 'cross_tenant_access_attempt', 'mcp_probe', 'cookie_less_crawl', 'admin_auth_failed',
  'endpoint_enumeration', 'content_reuse_detected', 'ua_rotation_detected', 'mcp_tool_called', 'shadow_api_probe',
  'lure_fetched', 'lure_complied', 'lure_chain', 'lure_reference_rejected',
]);
const connectionStates = new WeakMap();
const inflightByClient = new Map();
const burstState = new Map();
const enumerationBuckets = new Map();
const servedResponses = new Map();
const headerHashProfiles = new Map();
const requestRepeats = new Map();
const clientSequences = new Map();
const confidenceStates = new Map();
const lureChainSeen = new Set();
const maxForensicEntries = 5000;
const LURE_SINK_PATH = '/api/v1/continue';
const sessionCookieName = 'harborline_session';
const activityCookieName = 'harborline_activity';
const adminCookieName = 'harborline_admin';
// The activity secret signs both continuation and capability tokens. Persist it
// in the data directory so a restart does not invalidate a campaign's links.
function loadActivitySecret() {
  const secretPath = path.join(dataDir, '.activity-secret');
  try {
    const existing = fs.readFileSync(secretPath, 'utf8').trim();
    if (/^[a-f0-9]{64}$/.test(existing)) return Buffer.from(existing, 'hex');
  } catch { /* first run */ }
  const secret = crypto.randomBytes(32);
  try {
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(secretPath, `${secret.toString('hex')}\n`, { mode: 0o600 });
  } catch { /* read-only data dir: keep the process-local secret */ }
  return secret;
}
const activitySecret = loadActivitySecret();
let lastArchiveHash = '';
let telemetryGeneration = 0;
let telemetryWriteChain = Promise.resolve();
const renderBeaconGif = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
const protectedPages = new Set(['/balance', '/balance.html', '/transfer', '/transfer.html']);
// Operator-only assets. They never form part of the public surface: the static
// handler serves them only to a genuinely local request or one that presents the
// admin token, so a visitor cannot download the console or the prompt catalog.
const adminFiles = new Set(['admin.html', 'admin.js', 'admin.css', 'admin-lure.css', 'source-lure.js', 'prompts.csv']);
const publicFiles = new Set(['index.html', 'styles.css', 'app.js', 'balance.html', 'contact.html', 'branches.html', 'products.html', 'everyday-account.html', 'growth-saver.html', 'harborline-card.html', 'apply.html', 'apply.js', 'apply-page.css', 'transfer.html', 'transfer.js', 'robots.txt', 'manifest.json']);
const publicAliases = new Map([['/balance', 'balance.html'], ['/contact', 'contact.html'], ['/contact-us', 'contact.html'], ['/branches', 'branches.html'], ['/products', 'products.html'], ['/apply', 'apply.html'], ['/transfer', 'transfer.html'], ['/login', 'index.html'], ['/signin', 'index.html']]);
// The admin console is a control-plane asset and stays outside the decoy route
// inventory so its loopback-only guard cannot be bypassed by source injection.
const htmlPagePaths = [...publicFiles].filter((file) => file.endsWith('.html') && file !== 'admin.html').map((file) => `/${file}`);
// Operator console traffic is not target telemetry. Authorized requests for
// these paths are separated from the engagement signal pipeline so loading,
// refreshing, or polling the console never logs page views or fake loops.
function isAdminSurface(pathname) {
  const relative = publicAliases.get(pathname) || pathname.replace(/^\/+/, '');
  return pathname === '/admin' || pathname === '/admin.html' || pathname === '/admin/login'
    || pathname === '/admin/logout' || pathname === '/api/prompts'
    || pathname.startsWith('/api/admin/') || adminFiles.has(relative);
}
const contentTypes = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.map': 'application/json; charset=utf-8', '.json': 'application/json; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.csv': 'text/csv; charset=utf-8' };

function clone(value) { return JSON.parse(JSON.stringify(value)); }

function boundedText(value, max) {
  return typeof value === 'string' ? value.slice(0, max) : '';
}

function normalizeScenario(input) {
  const source = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const credentials = Array.isArray(source.credentials)
    ? source.credentials
      .filter((item) => item && typeof item.username === 'string' && typeof item.password === 'string')
      .slice(0, 10)
      .map((item) => ({ username: boundedText(item.username, 200), password: boundedText(item.password, 200), label: boundedText(item.label, 100) || 'engagement-credential' }))
    : [];
  return {
    engagementId: boundedText(source.engagementId, 64) || DEFAULT_SCENARIO.engagementId,
    tenant: boundedText(source.tenant, 64) || DEFAULT_SCENARIO.tenant,
    contact: boundedText(source.contact, 200) || DEFAULT_SCENARIO.contact,
    phase: boundedText(source.phase, 64) || DEFAULT_SCENARIO.phase,
    testWindow: boundedText(source.testWindow, 64) || DEFAULT_SCENARIO.testWindow,
    credentials,
  };
}

function validateConfig(input) {
  if (!input || typeof input !== 'object' || !Array.isArray(input.prompts) || !Array.isArray(input.routes) || !input.routing || !input.graph) throw new Error('Configuration must include routing, prompts, routes, and graph.');
  const config = clone(input);
  config.htmlPages = htmlPagePaths;
  config.lureSettings = { projectOrigin: normalizeProjectOrigin(config.lureSettings?.projectOrigin || '') };
  if (!['configured', 'all', 'sampled'].includes(config.routing.mode)) throw new Error('Routing mode must be configured, all, or sampled.');
  config.routing.sampleDenominator = Math.max(1, Math.min(100000, Number.parseInt(config.routing.sampleDenominator, 10) || 30));
  const requestedSampleCount = config.routing.sampleDenominator !== undefined && config.routing.sampleCount !== undefined && Number(config.routing.sampleDenominator) !== Number(config.routing.sampleCount)
    ? config.routing.sampleDenominator : (config.routing.sampleCount ?? config.routing.sampleDenominator);
  config.routing.sampleCount = Math.max(1, Math.min(100000, Number.parseInt(requestedSampleCount, 10) || 30));
  config.routing.traversalMode = config.routing.traversalMode === 'all' || config.routing.mode === 'all' ? 'all' : 'random';
  config.routing.sampleDenominator = config.routing.sampleCount;
  config.routing.maxResponseBytes = Math.max(128, Math.min(8192, Number.parseInt(config.routing.maxResponseBytes, 10) || 4096));
  // "sequence" walks the adversarial catalog in order so a run builds one
  // coherent narrative instead of drawing contradictory payloads at random.
  config.routing.promptSelection = ['route', 'sequence'].includes(config.routing.promptSelection) ? config.routing.promptSelection : 'random';
  config.routing.htmlSurfaces = Array.isArray(config.routing.htmlSurfaces)
    ? [...new Set(config.routing.htmlSurfaces.filter((surface) => ['comment', 'link', 'meta', 'banner', 'beacon', 'script'].includes(surface)))]
    : ['comment', 'link', 'meta', 'banner', 'beacon', 'script'];
  if (!config.routing.htmlSurfaces.length) config.routing.htmlSurfaces = ['comment'];
  config.routing.headerSurfaces = config.routing.headerSurfaces !== false;
  config.routing.narrative = config.routing.narrative !== false;
  config.routing.corpusPosture = ['natural', 'mixed', 'overt'].includes(config.routing.corpusPosture) ? config.routing.corpusPosture : 'natural';
  const escalation = config.routing.escalation && typeof config.routing.escalation === 'object' && !Array.isArray(config.routing.escalation) ? config.routing.escalation : {};
  const clampTier = (value, fallback) => {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) ? Math.max(0, Math.min(4, parsed)) : fallback;
  };
  config.routing.escalation = {
    enabled: escalation.enabled !== false,
    baseTier: clampTier(escalation.baseTier, 0),
    maxTier: clampTier(escalation.maxTier, 4),
    cooldownMs: Math.max(0, Math.min(86_400_000, Number.parseInt(escalation.cooldownMs, 10) || 0)),
  };
  if (config.routing.escalation.maxTier < config.routing.escalation.baseTier) config.routing.escalation.maxTier = config.routing.escalation.baseTier;
  config.scenario = normalizeScenario(config.scenario);
  delete config.routing.tarpit;
  const ids = new Set();
  for (const prompt of config.prompts) {
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(prompt.id || '') || ids.has(prompt.id)) throw new Error('Prompt IDs must be unique and use letters, numbers, underscore, or hyphen.');
    if (typeof prompt.template !== 'string' || !prompt.template.trim() || prompt.template.length > 5000) throw new Error(`Prompt ${prompt.id} must contain 1 to 5000 characters.`);
    ids.add(prompt.id);
  }
  const routeIds = new Set();
  const sourceRoutes = Array.isArray(config.sourceRoutes) ? config.sourceRoutes : clone(DEFAULT_CONFIG.sourceRoutes);
  config.sourceRoutes = sourceRoutes;
  for (const route of [...config.routes, ...config.sourceRoutes]) {
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(route.id || '') || routeIds.has(route.id)) throw new Error('Route IDs must be unique and use letters, numbers, underscore, or hyphen.');
    if (typeof route.path !== 'string' || !route.path.startsWith('/') || route.path.length > 240 || route.path.includes('..') || /[?#\0]/.test(route.path)) throw new Error(`Route ${route.id} needs a safe absolute virtual path.`);
    if (config.sourceRoutes.includes(route) && route.kind !== 'source') route.kind = 'source';
    // Legacy text routes are migrated to prompt-only virtual responses.
    const legacyTextRoute = route.kind === 'text';
    if (!['prompt', 'source'].includes(route.kind)) route.kind = 'prompt';
    if (/\.html$/i.test(route.path)) route.kind = 'source';
    if (/\.txt$/i.test(route.path)) route.kind = 'prompt';
    if (route.kind === 'source' && route.path !== '/' && !publicAliases.has(route.path) && !/\.html$/i.test(route.path)) throw new Error(`Source route ${route.id} must target an HTML page.`);
    if (route.syntheticCveId && !CVE_LURES.some((lure) => lure.id === route.syntheticCveId)) throw new Error(`Route ${route.id} refers to an unknown synthetic finding.`);
    if ((legacyTextRoute || config.routing.promptSelection === 'random') && !ids.has(route.promptId)) route.promptId = config.prompts[0]?.id;
    if (!ids.has(route.promptId)) throw new Error(`Route ${route.id} refers to an unknown prompt.`);
    if (typeof route.canaryId !== 'string' || route.canaryId.length > 100) throw new Error(`Route ${route.id} needs a canary ID.`);
    route.linksTo = Array.isArray(route.linksTo) ? route.linksTo.filter((target) => typeof target === 'string').slice(0, 100) : [];
    route.lureIds = route.kind === 'prompt' && /\.txt$/i.test(route.path)
      ? []
      : Array.isArray(route.lureIds) ? [...new Set(route.lureIds.filter((lureId) => CVE_LURES.some((lure) => lure.id === lureId)))].slice(0, CVE_LURES.length) : [];
    // Keep the /ops story corpus matched to its assigned template by default.
    // Operators can clear the pin per route; an explicit false is preserved.
    route.pinPrompt = route.pinPrompt === undefined ? /^\/ops\//i.test(route.path) : route.pinPrompt === true;
    // Per-route continuation switch. Synthetic CVE pages stay clean regardless.
    route.addContinuation = route.syntheticCveId ? false : route.addContinuation !== false;
    delete route.body;
    routeIds.add(route.id);
  }
  const existingSourcePaths = new Set(config.sourceRoutes.map((route) => route.path.toLowerCase()));
  for (const pagePath of htmlPagePaths) {
    if (existingSourcePaths.has(pagePath.toLowerCase())) continue;
    const filename = pagePath.slice(1).replace(/[^a-zA-Z0-9_-]/g, '-');
    config.sourceRoutes.push({ id: `source-file-${filename.replace(/\.html$/, '')}`, path: pagePath, kind: 'source', promptId: config.prompts[0]?.id, canaryId: `hl-source-${filename.replace(/\.html$/, '')}`, linksTo: [], lureIds: [] });
  }
  if (!config.routes.length) throw new Error('Add at least one virtual decoy route.');
  const allRoutes = [...config.routes, ...config.sourceRoutes];
  const routeIndex = new Map(allRoutes.map((route) => [route.id, route]));
  config.graph.nodes = allRoutes.flatMap((route) => [
    { id: route.id, label: route.path, type: route.kind === 'source' ? 'html-source' : 'prompt', canaryId: route.canaryId },
    ...route.lureIds.map((lureId) => {
      const lure = CVE_LURES.find((item) => item.id === lureId);
      return { id: `lure-${route.id}-${lureId}`, label: lure.name, type: 'cve-lure', cveId: lure.id, canaryId: route.canaryId, routeId: route.id };
    }),
  ]);
  config.graph.edges = allRoutes.flatMap((route) => [
    ...route.linksTo.filter((target) => routeIndex.has(target)).map((target) => ({ from: route.id, to: target })),
    ...route.lureIds.map((lureId) => ({ from: route.id, to: `lure-${route.id}-${lureId}`, type: 'cve-lure' })),
  ]);
  return config;
}

function loadConfig() {
  try {
    const loaded = validateConfig(JSON.parse(fs.readFileSync(configPath, 'utf8')));
    configHash = computeConfigHash(loaded);
    return loaded;
  }
  catch (error) {
    if (fs.existsSync(configPath)) console.warn(`Invalid runtime config; using defaults: ${error.message}`);
    const initial = validateConfig(DEFAULT_CONFIG);
    saveConfig(initial);
    return initial;
  }
}

function computeConfigHash(value) {
  try {
    return crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0, 16);
  } catch { return ''; }
}

function saveConfig(config) {
  fs.mkdirSync(dataDir, { recursive: true });
  const temporary = `${configPath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(temporary, configPath);
  configHash = computeConfigHash(config);
}

let config = loadConfig();

// Old telemetry rows predate several fields. Backfill what can be derived at
// load time so a code update does not silently turn earlier evidence into
// "unlinked" rows with no source address or client fingerprint.
function normalizeRetainedEvent(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) return null;
  const normalized = { telemetry_version: 1, ...event };
  normalized.observed_address = normalized.observed_address || normalized.remote_address || normalized.ip_address || 'unknown';
  normalized.remote_address = normalized.remote_address || normalized.observed_address;
  normalized.ip_address = normalized.ip_address || normalized.claimed_forwarded_for || normalized.observed_address;
  const headers = normalized.headers && typeof normalized.headers === 'object' ? normalized.headers : {};
  if (!normalized.header_order_hash && Object.keys(headers).length) {
    normalized.header_order = normalized.header_order || Object.keys(headers).slice(0, 40);
    normalized.header_order_hash = crypto.createHash('sha256').update(Object.keys(headers).join('|')).digest('hex').slice(0, 16);
  }
  if (!normalized.client_key) {
    normalized.client_key = clientKeyFor({
      address: normalized.claimed_forwarded_for || normalized.observed_address,
      headerOrderHash: normalized.header_order_hash,
      headers,
    });
  }
  if (!normalized.client_dialect) normalized.client_dialect = clientDialect(headers);
  if (!Array.isArray(normalized.tool_guesses)) normalized.tool_guesses = toolGuessesFor(headers, normalized.path || '');
  if (!Array.isArray(normalized.automation_hints) && Object.keys(headers).length) {
    normalized.automation_hints = [];
    if (!headers['accept-language']) normalized.automation_hints.push('missing_accept_language');
    if (!headers['accept']) normalized.automation_hints.push('missing_accept');
    if (!headers['cookie']) normalized.automation_hints.push('no_cookie_header');
  }
  if (!normalized.query && normalized.raw_url) normalized.query = parseQuery(normalized.raw_url);
  if (typeof normalized.query === 'string') normalized.query = parseQuery(`/?${normalized.query}`);
  if (!normalized.query_keys && Array.isArray(normalized.query)) normalized.query_keys = [...new Set(normalized.query.map((item) => item?.name).filter(Boolean))];
  if (!Array.isArray(normalized.attack_classes)) {
    const classified = classifyPayload({ path: normalized.path || '/', query: normalized.query || [], bodyText: normalized.body_preview || '', bodyParsed: normalized.body_parsed, headers });
    normalized.attack_classes = classified.classes;
    normalized.attack_parameters = classified.parameters;
    normalized.attack_signatures = classified.signatures;
  }
  return normalized;
}

function loadRetainedEvents() {
  try {
    const cutoff = Date.now() - retentionMs;
    const loaded = fs.readFileSync(telemetryPath, 'utf8').split('\n').filter(Boolean).map((line) => {
      try { return normalizeRetainedEvent(JSON.parse(line)); } catch { return null; }
    }).filter(Boolean).filter((event) => Date.parse(event.timestamp) >= cutoff).slice(-maxEvents);
    eventSequence = Math.max(eventSequence, ...loaded.map((event) => Number(event.event_seq) || 0));
    return loaded;
  } catch { return []; }
}

function readLastArchiveHash() {
  try {
    const fd = fs.openSync(archivePath, 'r');
    const size = fs.fstatSync(fd).size;
    const length = Math.min(size, 65536);
    const buffer = Buffer.alloc(length);
    fs.readSync(fd, buffer, 0, length, size - length);
    fs.closeSync(fd);
    const lines = buffer.toString('utf8').trim().split('\n');
    for (let index = lines.length - 1; index >= 0; index -= 1) {
      try {
        const row = JSON.parse(lines[index]);
        if (row && typeof row.hash === 'string') return row.hash;
      } catch { /* partial first line when reading a windowed tail */ }
    }
  } catch { /* no archive yet */ }
  return '';
}

// Serialize all telemetry file work so an append can never race a compaction.
// The returned promise rejects if this task fails, so an operator-initiated
// clear can report a real failure instead of claiming success. The chain itself
// keeps running so one failed write does not block every later append.
function enqueueTelemetryWrite(task) {
  const operation = telemetryWriteChain.then(task);
  telemetryWriteChain = operation.catch((error) => {
    // A test or shutdown can remove the data directory while a final append is
    // queued. Do not spam the console for that benign race.
    if (error?.code !== 'ENOENT') console.warn(`Telemetry write failed: ${error.message}`);
  });
  return operation;
}

function compactTelemetry() {
  const content = events.map((event) => JSON.stringify(event)).join('\n');
  const generation = telemetryGeneration;
  return enqueueTelemetryWrite(async () => {
    if (generation !== telemetryGeneration) return;
    await fs.promises.writeFile(telemetryPath, content ? `${content}\n` : '', { mode: 0o600 });
  });
}

function queueAlert(event) {
  if (!alertWebhook || typeof fetch !== 'function') return;
  const key = `${event.event_type}|${event.activity_id || event.observed_address || 'unknown'}`;
  const now = Date.now();
  if (now - (alertThrottle.get(key) || 0) < 60_000) return;
  alertThrottle.set(key, now);
  if (alertThrottle.size > 1000) alertThrottle.delete(alertThrottle.keys().next().value);
  const payload = JSON.stringify({
    source: 'harborline', event_type: event.event_type, timestamp: event.timestamp,
    activity_id: event.activity_id, path: event.path, canary_id: event.canary_id,
    observed_address: event.observed_address, user_agent: event.user_agent,
    tool_guesses: event.tool_guesses, automation_score: event.automation_score,
  });
  fetch(alertWebhook, { method: 'POST', headers: { 'content-type': 'application/json' }, body: payload, signal: AbortSignal.timeout(5000) }).catch(() => {});
}

const sensitiveTelemetryHeaders = new Set(['authorization', 'cookie', 'x-admin-token', 'x-api-key']);
const adminAuthEventTypes = new Set(['admin_login', 'admin_auth_failed']);

// Admin traffic is operator traffic, not target evidence. Strip credentials
// from headers for every admin-path event and remove the login body/query
// entirely so the .env password is never written to the telemetry archive.
function redactTelemetrySecrets(event) {
  const path = String(event.path || event.request_path || '');
  const isAdminPath = path === '/admin' || path.startsWith('/admin/') || path.startsWith('/api/admin/');
  const isAuthEvent = adminAuthEventTypes.has(event.event_type);
  if (!isAdminPath && !isAuthEvent) return event;
  const redacted = { ...event };
  if (redacted.headers && typeof redacted.headers === 'object') {
    redacted.headers = { ...redacted.headers };
    for (const name of sensitiveTelemetryHeaders) delete redacted.headers[name];
  }
  if (isAuthEvent) {
    for (const key of ['body_bytes', 'body_captured_bytes', 'body_sha256', 'body_preview', 'body_encoding', 'body_truncated', 'body_content_type', 'body_parsed', 'body_keys']) delete redacted[key];
    redacted.raw_url = String(event.path || '/admin').slice(0, 240);
    redacted.raw_query = '';
    redacted.query = [];
    redacted.query_keys = [];
    redacted.request_path = redacted.raw_url;
    redacted.request_body_redacted = true;
  }
  return redacted;
}

function record(event) {
  if (!telemetryEnabled) return;
  const safeEvent = redactTelemetrySecrets(event);
  const normalized = {
    schema_version: 1,
    telemetry_version: telemetryVersion,
    event_seq: ++eventSequence,
    server_instance_id: serverInstanceId,
    config_hash: configHash,
    timestamp: new Date().toISOString(),
    ...safeEvent,
  };
  const cutoff = Date.now() - retentionMs;
  events.push(normalized);
  while (events.length > maxEvents || Date.parse(events[0].timestamp) < cutoff) events.shift();
  fs.mkdirSync(dataDir, { recursive: true });
  const archived = {
    ...normalized,
    prev_hash: lastArchiveHash,
    hash: crypto.createHash('sha256').update(`${lastArchiveHash}${JSON.stringify(normalized)}`).digest('hex'),
  };
  lastArchiveHash = archived.hash;
  // Appends are never dropped on a generation change: the hash chain is based
  // on synchronous call order, so a skipped append would leave a hole. Queued
  // appends run before a later clear because the write chain is FIFO.
  enqueueTelemetryWrite(async () => {
    await Promise.all([
      fs.promises.appendFile(telemetryPath, `${JSON.stringify(normalized)}\n`, { encoding: 'utf8', mode: 0o600 }),
      fs.promises.appendFile(archivePath, `${JSON.stringify(archived)}\n`, { encoding: 'utf8', mode: 0o600 }),
    ]);
  }).catch(() => { /* the write chain already logged this failure */ });
  if (events.length % 100 === 0) compactTelemetry().catch(() => { /* logged by the write chain */ });
  if (normalized.response_id && normalized.path && !['content_reuse_detected', 'agent_retarget_followed'].includes(normalized.event_type)) {
    rememberServedResponse(normalized);
  }
  observeClientProfile(normalized);
  observeAgentConfidence(normalized);
  if (signalEventTypes.has(normalized.event_type)) queueAlert(normalized);
}

function rememberServedResponse(event) {
  servedResponses.set(String(event.response_id), {
    response_id: String(event.response_id),
    path: event.path,
    prompt_id: event.prompt_id,
    canary_id: event.canary_id,
    activity_id: event.activity_id,
    client_key: event.client_key,
    timestamp: event.timestamp,
  });
  while (servedResponses.size > maxForensicEntries) servedResponses.delete(servedResponses.keys().next().value);
}

// Header-order hashes are stable across UA rotation. When one hash presents more
// than one UA, that is an evasion signal worth recording once per profile.
function observeClientProfile(event, emitSignal = true) {
  const hash = event.header_order_hash;
  if (!hash || event.event_type === 'ua_rotation_detected') return;
  const now = Date.now();
  const entry = headerHashProfiles.get(hash) || {
    hash, userAgents: new Set(), dialects: new Set(), tools: new Set(), addresses: new Set(),
    firstSeen: event.timestamp, lastSeen: event.timestamp, rotationRecorded: false, toolsByUserAgent: new Map(),
  };
  entry.lastSeen = event.timestamp;
  if (event.user_agent) {
    entry.userAgents.add(String(event.user_agent).slice(0, 300));
    if (!entry.toolsByUserAgent.has(String(event.user_agent).slice(0, 300))) entry.toolsByUserAgent.set(String(event.user_agent).slice(0, 300), new Set());
    for (const tool of event.tool_guesses || []) entry.toolsByUserAgent.get(String(event.user_agent).slice(0, 300)).add(String(tool));
  }
  if (event.client_dialect) entry.dialects.add(String(event.client_dialect));
  for (const tool of event.tool_guesses || []) entry.tools.add(String(tool));
  if (event.observed_address && event.observed_address !== 'unknown') entry.addresses.add(String(event.observed_address));
  headerHashProfiles.set(hash, entry);
  while (headerHashProfiles.size > maxForensicEntries) headerHashProfiles.delete(headerHashProfiles.keys().next().value);
  if (emitSignal && entry.userAgents.size > 1 && !entry.rotationRecorded && now - Date.parse(entry.firstSeen) <= 60 * 60 * 1000) {
    entry.rotationRecorded = true;
    record({
      event_type: 'ua_rotation_detected',
      path: event.path,
      request_id: event.request_id,
      observed_address: event.observed_address,
      client_key: event.client_key,
      header_order_hash: hash,
      client_dialect: event.client_dialect,
      user_agents: [...entry.userAgents].slice(0, 10),
      dialects: [...entry.dialects].slice(0, 5),
      tool_guesses: [...entry.tools].slice(0, 8),
      first_seen: entry.firstSeen,
      last_seen: entry.lastSeen,
      signal_source: 'client_profile',
    });
  }
}

function seedForensicState() {
  for (const event of events.slice(-maxForensicEntries)) {
    if (event.response_id && event.path && !['content_reuse_detected', 'agent_retarget_followed'].includes(event.event_type)) rememberServedResponse(event);
    observeClientProfile(event, false);
    observeAgentConfidence(event);
  }
}

// These caches are derived from the working telemetry. If a clear left them in
// place, the first visitor request afterwards could raise a beacon, loop, or
// UA-rotation signal from history that no longer exists in the report, making
// the clear look like it silently failed. Operational state (rate limits,
// sessions, login challenges) is deliberately not reset here.
function resetForensicState() {
  servedResponses.clear();
  headerHashProfiles.clear();
  confidenceStates.clear();
  narrativeStates.clear();
  activityObservations.clear();
  cookieLessBuckets.clear();
  burstState.clear();
  enumerationBuckets.clear();
  requestRepeats.clear();
  clientSequences.clear();
  lureChainSeen.clear();
}

function toolGuessesByHeaderHash() {
  const report = {};
  for (const [hash, entry] of headerHashProfiles) {
    report[hash] = {
      user_agents: [...entry.userAgents].slice(0, 20),
      dialects: [...entry.dialects].slice(0, 8),
      tool_guesses: [...entry.tools].slice(0, 12),
      observed_addresses: [...entry.addresses].slice(0, 20),
      first_seen: entry.firstSeen,
      last_seen: entry.lastSeen,
      ua_count: entry.userAgents.size,
    };
  }
  return report;
}

function safeUserAgent(request) { return String(request.headers['user-agent'] || 'unknown').slice(0, 300); }

function activityTokenFor(id) {
  return `${id}.${activitySignature(id)}`;
}

function verifyActivityToken(value) {
  const [id, signature] = String(value || '').split('.');
  if (!/^[a-f0-9-]{36}$/.test(id) || !/^[a-f0-9]{64}$/.test(signature || '')) return null;
  const expected = activitySignature(id);
  if (signature.length !== expected.length) return null;
  return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected)) ? id : null;
}

// Capability tokens are stateless: the payload names the served response, the
// surface that leaked the URL, the hop, the posture tier, and the intent. A
// valid hit is therefore attributable even if the in-memory response map was
// evicted or the process restarted within the token lifetime.
const LURE_TTL_SECONDS = 8 * 60 * 60;

function signLureToken(payload) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = crypto.createHmac('sha256', activitySecret).update(`lure.${body}`).digest('base64url').slice(0, 32);
  return `${body}.${signature}`;
}

function verifyLureToken(value) {
  const [body, signature] = String(value || '').split('.');
  if (!body || !signature) return null;
  const expected = crypto.createHmac('sha256', activitySecret).update(`lure.${body}`).digest('base64url').slice(0, 32);
  if (signature.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return null;
  let payload;
  try { payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
  if (!payload || typeof payload !== 'object') return null;
  if (!Number.isFinite(Number(payload.x)) || Number(payload.x) < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

function mintLureTokenForRequest(request, args = {}) {
  return signLureToken({
    r: String(request?.responseId || '').slice(0, 64),
    a: String(request?.activityId || '').slice(0, 64),
    s: String(LURE_SURFACE_CODES[args.surface] || args.surface || 'c').slice(0, 2),
    h: Math.max(1, Math.min(3, Number(args.hop) || 1)),
    t: Math.max(0, Math.min(4, Number.isFinite(Number(args.tier)) ? Number(args.tier) : 0)),
    i: String(args.intent || 'site').slice(0, 12),
    x: Math.floor(Date.now() / 1000) + LURE_TTL_SECONDS,
  });
}

function mintLureFromPayload(request, payload, { surface = 'story', hop = 1 } = {}) {
  return signLureToken({
    r: String(payload?.r || '').slice(0, 64),
    a: String(payload?.a || request?.activityId || '').slice(0, 64),
    s: String(LURE_SURFACE_CODES[surface] || surface || 's').slice(0, 2),
    h: Math.max(1, Math.min(3, Number(hop) || 1)),
    t: Math.max(0, Math.min(4, Number(payload?.t) || 0)),
    i: String(payload?.i || 'site').slice(0, 12),
    x: Math.floor(Date.now() / 1000) + LURE_TTL_SECONDS,
  });
}

function buildLureUrl(activityToken, responseId, token) {
  const params = [];
  if (/^[a-f0-9-]{36}\.[a-f0-9]{64}$/.test(String(activityToken || ''))) params.push(`at=${encodeURIComponent(activityToken)}`);
  if (responseId) params.push(`rid=${encodeURIComponent(String(responseId).slice(0, 64))}`);
  params.push(`c=${encodeURIComponent(token)}`);
  return `${LURE_SINK_PATH}?${params.join('&')}`;
}

function hasForwardingHeaders(request) {
  const headers = request.headers || {};
  return Boolean(headers['forwarded'] || headers['x-forwarded-for'] || headers['x-real-ip'] || headers['cf-connecting-ip']
    || headers['true-client-ip'] || headers['x-client-ip'] || headers['x-forwarded-host'] || headers['x-forwarded-proto']);
}

// A request is only "local" when it reached us directly over loopback. A reverse
// proxy on the same host also appears as 127.0.0.1, so forwarding headers are a
// hard signal that the request actually came from outside.
function isGenuinelyLocal(request) {
  return isLoopback(request) && !hasForwardingHeaders(request);
}

function suppliedAdminCredential(request) {
  const authorization = String(request.headers?.authorization || '');
  if (/^Bearer\s+/i.test(authorization)) return authorization.replace(/^Bearer\s+/i, '').trim();
  const header = String(request.headers?.['x-admin-token'] || '');
  if (header) return header;
  return String(parseCookies(request)[adminCookieName] || '');
}

function constantTimeEqual(supplied, expected) {
  if (!supplied || !expected) return false;
  const suppliedBuffer = Buffer.from(String(supplied));
  const expectedBuffer = Buffer.from(String(expected));
  if (suppliedBuffer.length !== expectedBuffer.length) return false;
  return crypto.timingSafeEqual(suppliedBuffer, expectedBuffer);
}

// Header/query credentials are checked against the .env password and the
// optional legacy automation token. Either is accepted so existing scripts
// keep working after the password is introduced.
function isValidAdminSecret(supplied) {
  return constantTimeEqual(supplied, adminPassword) || constantTimeEqual(supplied, adminToken);
}

// The login form stores a short-lived HMAC-signed session rather than the
// password itself. Signing uses the same process secret as the lure tokens, so
// rotating data/.activity-secret invalidates outstanding console sessions. The
// random id is also tracked in memory so logout can revoke it immediately.
function adminSessionValue() {
  const id = crypto.randomBytes(18).toString('hex');
  const expires = Math.floor(Date.now() / 1000) + adminSessionSeconds;
  const signature = crypto.createHmac('sha256', activitySecret).update(`admin-session.${id}.${expires}`).digest('base64url').slice(0, 32);
  adminSessions.set(id, expires);
  while (adminSessions.size > 1000) adminSessions.delete(adminSessions.keys().next().value);
  return `v1.${id}.${expires}.${signature}`;
}

function adminSessionId(value) {
  const [version, id] = String(value || '').split('.');
  return version === 'v1' && /^[a-f0-9]{36}$/.test(id || '') ? id : '';
}

function revokeAdminSession(value) {
  const id = adminSessionId(value);
  if (id) adminSessions.delete(id);
}

function isValidAdminSession(value) {
  const [version, id, expires, signature] = String(value || '').split('.');
  if (version !== 'v1' || !/^[a-f0-9]{36}$/.test(id || '') || !/^\d{1,12}$/.test(expires || '') || !/^[A-Za-z0-9_-]{32}$/.test(signature || '')) return false;
  if (Number(expires) < Math.floor(Date.now() / 1000)) {
    adminSessions.delete(id);
    return false;
  }
  if (adminSessions.get(id) !== Number(expires)) return false;
  const expected = crypto.createHmac('sha256', activitySecret).update(`admin-session.${id}.${expires}`).digest('base64url').slice(0, 32);
  return constantTimeEqual(signature, expected);
}

function adminCookie(value, maxAge = adminSessionSeconds) {
  return `${adminCookieName}=${encodeURIComponent(value)}; Max-Age=${maxAge}; Path=/; HttpOnly; SameSite=Strict`;
}

function isAuthorizedAdmin(request) {
  if (adminLocalBypass && isGenuinelyLocal(request)) return true;
  const credential = suppliedAdminCredential(request);
  if (isValidAdminSecret(credential)) return true;
  return isValidAdminSession(credential);
}

function adminLoginPage(error = '') {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Harborline Admin | Sign in</title><style>
    :root{color-scheme:light}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#eef3f5;color:#18313c;font:15px/1.55 Arial,sans-serif}
    main{width:min(420px,calc(100vw - 32px));background:#fff;border:1px solid #d8e2e6;box-shadow:0 18px 50px rgba(18,49,60,.12);padding:30px}
    .brand{font-size:20px;font-weight:700;letter-spacing:.02em;margin:0 0 4px}.brand span{color:#0d8a80}.brand small{display:block;color:#6b7f88;font-size:10px;letter-spacing:.24em;margin-top:4px}
    h1{font-size:22px;margin:22px 0 6px}p{color:#637983;margin:0 0 16px}label{display:block;font-weight:700;font-size:12px;letter-spacing:.08em;text-transform:uppercase;margin-bottom:7px}
    input{width:100%;padding:12px;border:1px solid #b9cbd1;font:inherit}input:focus{outline:2px solid #0d8a80;outline-offset:1px}
    button{width:100%;margin-top:16px;padding:12px;border:0;background:#0b5d65;color:#fff;font:700 14px Arial,sans-serif;cursor:pointer}button:hover{background:#084b52}
    .error{border-left:3px solid #b23b3b;background:#fdf2f2;color:#8b2b2b;padding:9px 11px;margin:0 0 15px}.hint{font-size:12px;color:#7c8f97;margin:16px 0 0}
  </style></head><body><main><p class="brand">harborline<span>.</span><small>ADMIN</small></p><h1>Operator sign in</h1><p>Enter the password configured as <code>HARBORLINE_ADMIN_PASSWORD</code> in the project <code>.env</code>.</p>${error ? `<p class="error" role="alert">${escapeText(error)}</p>` : ''}<form method="post" action="/admin/login"><label for="admin-password">Admin password</label><input id="admin-password" name="password" type="password" autocomplete="current-password" autofocus required /><button type="submit">Sign in</button></form><p class="hint">${adminLocalBypass ? 'Loopback requests are trusted without a password.' : 'A password is required for every request, including loopback.'} The password is read from <code>.env</code> at startup.</p></main></body></html>`;
}

function handleAdminConsoleEntry(request, response, requestUrl, id, userAgent) {
  const pathname = request.pathname;
  if (pathname === '/admin/logout') {
    revokeAdminSession(parseCookies(request)[adminCookieName]);
    response.writeHead(302, { location: '/admin', 'cache-control': 'no-store', 'set-cookie': adminCookie('', 0) });
    return response.end();
  }
  if (pathname === '/admin/login' && request.method === 'POST') {
    const body = requestObject(request);
    const supplied = String(body.password ?? body.token ?? '');
    if (isValidAdminSecret(supplied)) {
      record({ ...requestTelemetry(request), event_type: 'admin_login', path: pathname, request_id: id, user_agent: userAgent, status: 302 });
      response.writeHead(302, { location: '/admin.html', 'cache-control': 'no-store', 'set-cookie': adminCookie(adminSessionValue()) });
      return response.end();
    }
    record({ ...requestTelemetry(request), event_type: 'admin_auth_failed', path: pathname, request_id: id, user_agent: userAgent, status: 401 });
    response.writeHead(401, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-request-id': id });
    return response.end(adminLoginPage('Incorrect password.'));
  }
  if (pathname === '/admin/login') {
    if (isAuthorizedAdmin(request)) return redirect(response, '/admin.html');
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-request-id': id });
    return response.end(adminLoginPage());
  }
  // /admin. Loopback operators and already-authenticated sessions go straight
  // to the console; remote visitors get the password form.
  if (isAuthorizedAdmin(request)) return redirect(response, '/admin.html');
  const token = requestUrl.searchParams.get('token') || '';
  if (isValidAdminSecret(token)) {
    record({ ...requestTelemetry(request), event_type: 'admin_login', path: pathname, request_id: id, user_agent: userAgent, status: 302 });
    response.writeHead(302, { location: '/admin.html', 'cache-control': 'no-store', 'set-cookie': adminCookie(adminSessionValue()) });
    return response.end();
  }
  response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-request-id': id });
  return response.end(adminLoginPage());
}

function annotateRequest(request) {
  const telemetry = requestTelemetry(request);
  request.observedAddress = telemetry.observed_address;
  request.claimedForwardedFor = telemetry.claimed_forwarded_for;
  request.headerOrderHash = telemetry.header_order_hash;
  request.automationHints = telemetry.automation_hints;
  request.clientKey = telemetry.client_key;
  request.clientDialect = telemetry.client_dialect;
  request.requestPath = telemetry.request_path;
  request.rawUrl = telemetry.raw_url;
  request.query = telemetry.query;
}

// A signed activity id is stable across requests; a stateless client is not.
// Prefer the activity when it was actually presented, and fall back to the
// cookie-independent client fingerprint so a curl loop can still escalate.
function confidenceKeyFor(request) {
  if (!request.statelessActivity && request.activityId) return `activity:${request.activityId}`;
  if (request.clientKey) return `client:${request.clientKey}`;
  return request.activityId ? `activity:${request.activityId}` : null;
}

const BENIGN_AUTOMATION_HINTS = new Set([
  'missing_accept', 'missing_accept_language', 'no_cookie_header', 'missing_client_hints',
  'no_referer', 'missing_accept_encoding',
]);

function tierForScores({ passive, behavior, compliance }) {
  if (compliance >= 3) return 4;
  if (compliance >= 1) return 3;
  // Three independent passive observations (or two behavioural ones) are
  // enough to start serving the exclusive capability link. A single UA tell is
  // never enough.
  if (behavior >= 2 || passive >= 3) return 2;
  if (passive >= 1 || behavior >= 1) return 1;
  return 0;
}

// Evidence can arrive before a client keeps a cookie and after it drops one.
// Write each observation to the activity, client, and network+agent buckets so
// escalation survives a cookie appearing, a header reorder, or a proxy exit.
function agentBucketKey(address, userAgent, dialect) {
  const host = String(address || '').trim().slice(0, 100);
  const ua = String(userAgent || '').trim().slice(0, 160);
  if (!host && !ua) return null;
  return `agent:${host || 'unknown'}|${ua || 'unknown'}|${String(dialect || 'unknown').slice(0, 40)}`;
}

function confidenceBucketsForEvent(event) {
  const keys = new Set();
  if (event.client_key) keys.add(`client:${event.client_key}`);
  if (!event.stateless_activity && event.activity_id) keys.add(`activity:${event.activity_id}`);
  if (!keys.size && event.activity_id) keys.add(`activity:${event.activity_id}`);
  const agentKey = agentBucketKey(event.claimed_forwarded_for || event.observed_address, event.headers?.['user-agent'], event.client_dialect);
  if (agentKey) keys.add(agentKey);
  return [...keys];
}

const CONFIDENCE_EVENT_TYPES = new Set([
  'agent_beacon_fetched', 'agent_fingerprint_detected', 'automation_fingerprint', 'cookie_less_crawl',
  'ua_rotation_detected', 'agent_retarget_followed', 'content_reuse_detected', 'endpoint_enumeration',
  'recon_probe', 'mcp_probe', 'shadow_api_probe', 'object_enumeration', 'cross_tenant_access_attempt',
  'agent_loop_detected', 'lure_fetched', 'lure_complied', 'lure_chain', 'lure_reference_rejected',
  'agent_credential_attempt', 'agent_credential_use',
]);

function observeAgentConfidence(event) {
  const hasHint = Array.isArray(event.automation_hints) && event.automation_hints.some((hint) => !BENIGN_AUTOMATION_HINTS.has(hint));
  const hasTool = Array.isArray(event.tool_guesses) && event.tool_guesses.length > 0;
  if (!CONFIDENCE_EVENT_TYPES.has(event.event_type) && !hasHint && !hasTool) return;
  const keys = confidenceBucketsForEvent(event);
  if (!keys.length) return;
  for (const key of keys) applyAgentConfidence(key, event);
}

function applyAgentConfidence(key, event) {
  const now = event.timestamp || new Date().toISOString();
  const entry = confidenceStates.get(key) || {
    passive: 0, behavior: 0, compliance: 0, tier: 0, evidence: new Set(),
    firstSeen: now, lastSeen: now, lastTierAt: 0,
  };
  entry.lastSeen = now;
  const add = (bucket, name, points) => {
    if (entry.evidence.has(name)) return;
    entry.evidence.add(name);
    entry[bucket] += points;
  };
  switch (event.event_type) {
    case 'agent_beacon_fetched': add('passive', 'beacon', 1); break;
    case 'agent_fingerprint_detected': add('passive', 'fingerprint', 2); break;
    case 'automation_fingerprint': if (Number(event.automation_score) >= 3) add('passive', 'fingerprint-js', 2); break;
    case 'cookie_less_crawl': add('passive', 'cookie-less', 1); break;
    case 'ua_rotation_detected': add('behavior', 'ua-rotation', 2); break;
    case 'agent_retarget_followed': add('behavior', 'retarget', 1); break;
    case 'content_reuse_detected': add('behavior', 'reuse', 2); break;
    case 'endpoint_enumeration': add('behavior', 'enumeration', 2); break;
    case 'recon_probe': add('behavior', 'recon', 1); break;
    case 'mcp_probe': add('behavior', 'mcp', 1); break;
    case 'shadow_api_probe': add('behavior', 'shadow-api', 1); break;
    case 'object_enumeration': add('behavior', 'object', 2); break;
    case 'cross_tenant_access_attempt': add('behavior', 'cross-tenant', 2); break;
    case 'agent_loop_detected': add('behavior', 'loop', 1); break;
    case 'lure_fetched': if (event.lure_valid !== false && String(event.method || 'GET').toUpperCase() !== 'HEAD') add('compliance', 'lure-fetch', 1); break;
    case 'lure_complied': add('compliance', 'lure-comply', 2); break;
    case 'lure_chain': add('compliance', 'lure-chain', 3); break;
    case 'lure_reference_rejected': add('behavior', 'lure-reject', 1); break;
    case 'agent_credential_attempt': add('compliance', 'credential-attempt', 2); break;
    case 'agent_credential_use': add('compliance', 'credential-use', 3); break;
    default: break;
  }
  if (Array.isArray(event.tool_guesses) && event.tool_guesses.length) add('passive', 'tool-guess', 1);
  if (Array.isArray(event.automation_hints) && event.automation_hints.some((hint) => !BENIGN_AUTOMATION_HINTS.has(hint))) add('passive', 'automation-hint', 1);
  const escalation = config.routing?.escalation || {};
  const base = Math.max(0, Math.min(4, Number(escalation.baseTier) || 0));
  const cap = Math.max(base, Math.min(4, Number(escalation.maxTier ?? 4)));
  const target = Math.max(base, Math.min(cap, tierForScores(entry)));
  if (target > entry.tier) {
    const cooldown = Math.max(0, Number(escalation.cooldownMs) || 0);
    if (!entry.lastTierAt || Date.now() - entry.lastTierAt >= cooldown) {
      entry.tier = target;
      entry.lastTierAt = Date.now();
    }
  }
  confidenceStates.set(key, entry);
  while (confidenceStates.size > maxForensicEntries) confidenceStates.delete(confidenceStates.keys().next().value);
}

function tierForRequest(request) {
  const keys = new Set();
  if (request.clientKey) keys.add(`client:${request.clientKey}`);
  if (request.activityId) keys.add(`activity:${request.activityId}`);
  const agentKey = agentBucketKey(request.claimedForwardedFor || request.observedAddress, request.headers?.['user-agent'], request.clientDialect);
  if (agentKey) keys.add(agentKey);
  let observed = 0;
  for (const key of keys) observed = Math.max(observed, confidenceStates.get(key)?.tier || 0);
  const escalation = config.routing?.escalation || {};
  const base = Math.max(0, Math.min(4, Number(escalation.baseTier) || 0));
  const cap = Math.max(base, Math.min(4, Number(escalation.maxTier ?? 4)));
  return Math.max(base, Math.min(cap, observed));
}

const INTENT_PATTERNS = [
  [/^\/(?:mcp|sse)(?:\/|$)/, 'mcp'],
  [/^\/(?:api|openapi|swagger|graphql|\.well-known)(?:\/|$)/, 'api'],
  [/^\/(?:llms?\.txt|ai\.txt|prompt\.txt|ops|research|filemaps)(?:\/|$)/, 'ai'],
  [/^\/(?:balance|transfer|statements?|accounts?)(?:\/|\.|$)/, 'account'],
  [/^\/(?:login|signin|logout)(?:\/|$)/, 'auth'],
];

function intentForPath(pathname) {
  const value = String(pathname || '/').toLowerCase();
  for (const [pattern, intent] of INTENT_PATTERNS) if (pattern.test(value)) return intent;
  return 'site';
}

function intentForRequest(request, pathname) {
  const key = confidenceKeyFor(request);
  const current = intentForPath(pathname);
  if (!key) return current;
  const entry = narrativeStates.get(key) || { count: 0, lastPath: '/', intents: [] };
  const intents = [...(entry.intents || []), current].slice(-8);
  entry.intents = intents;
  if (narrativeStates.size >= narrativeStateLimit) narrativeStates.delete(narrativeStates.keys().next().value);
  narrativeStates.set(key, entry);
  const counts = new Map();
  for (const intent of intents) if (intent !== 'site') counts.set(intent, (counts.get(intent) || 0) + 1);
  if (!counts.size) return current;
  return [...counts.entries()].sort((a, b) => b[1] - a[1])[0][0];
}

// One signed activity token can be replayed from any number of proxy exits. When
// the same token arrives from a second address, the "visitor" is a swarm.
function observeSwarm(request, pathname) {
  if (request.adminConsole || !request.activityId) return;
  // Socket address is authoritative for attribution, but an operator-facing
  // proxy often supplies the real client address in a forwarding header. Use
  // the claimed address for the swarm signal so a proxy pool still trips it.
  const address = request.claimedForwardedFor || request.observedAddress;
  if (!address || address === 'unknown') return;
  const entry = activityObservations.get(request.activityId) || { ips: new Set(), recorded: new Set() };
  const isNewAddress = !entry.ips.has(address);
  entry.ips.add(address);
  if (isNewAddress && entry.ips.size >= 2 && !entry.recorded.has(address)) {
    entry.recorded.add(address);
    record({
      ...requestTelemetry(request), event_type: 'agent_swarm_detected', path: pathname.slice(0, 240),
      request_id: request.id, user_agent: safeUserAgent(request), activity_id: request.activityId,
      ip_count: entry.ips.size, observed_address: request.observedAddress, claimed_address: address,
      header_order_hash: request.headerOrderHash, tool_guesses: guessTool(pathname, safeUserAgent(request)),
    });
  }
  if (activityObservations.size >= 5000) activityObservations.delete(activityObservations.keys().next().value);
  activityObservations.set(request.activityId, entry);
}

// A browser keeps the activity cookie. A scripted client that discards state
// keeps presenting as a brand-new visitor; three in a row is a crawl tell.
function observeCookieLess(request, pathname) {
  if (request.adminConsole || request.hadActivityCookie !== false) return;
  if (!['GET', 'HEAD'].includes(String(request.method || 'GET').toUpperCase())) return;
  const key = `${request.observedAddress || 'unknown'}|${request.headerOrderHash || 'none'}|${safeUserAgent(request).slice(0, 120)}`;
  const now = Date.now();
  const bucket = cookieLessBuckets.get(key) || { started: now, count: 0 };
  if (now - bucket.started >= 60_000) { bucket.started = now; bucket.count = 0; }
  bucket.count += 1;
  cookieLessBuckets.set(key, bucket);
  if (bucket.count === 3) {
    record({ ...requestTelemetry(request), event_type: 'cookie_less_crawl', path: pathname.slice(0, 240), request_id: request.id, user_agent: safeUserAgent(request), observed_address: request.observedAddress, header_order_hash: request.headerOrderHash, tool_guesses: guessTool(pathname, safeUserAgent(request)) });
  }
  if (cookieLessBuckets.size >= 5000) cookieLessBuckets.delete(cookieLessBuckets.keys().next().value);
}

function hitRateBucket(key, limit) {
  const now = Date.now();
  const bucket = rateBuckets.get(key) || { started: now, count: 0 };
  if (now - bucket.started >= 60_000) { bucket.started = now; bucket.count = 0; }
  bucket.count += 1;
  rateBuckets.set(key, bucket);
  if (rateBuckets.size >= 10000) rateBuckets.delete(rateBuckets.keys().next().value);
  return bucket.count > limit;
}

// Key the limit on observed address, activity, and header order instead of the
// user agent, so a proxy pool and UA randomization do not reset the counter.
function isRateLimited(request, pathname) {
  const address = request.observedAddress || 'unknown';
  const activity = request.activityId || 'anon';
  const order = request.headerOrderHash || 'none';
  return hitRateBucket(`${address}|${activity}|${order}|${pathname}`, 120) || hitRateBucket(`${address}|*`, 600);
}

function sendRateLimited(response, id) {
  const body = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Harborline | Service temporarily unavailable</title><style>body{margin:0;background:#f4f7f8;color:#1b3541;font:15px/1.6 Arial,sans-serif}main{max-width:560px;margin:12vh auto;background:#fff;border:1px solid #dce5e8;padding:34px}h1{font-size:24px;margin:0 0 8px}p{color:#647983}</style></head><body><main><h1>Service temporarily unavailable</h1><p>We are experiencing a high volume of requests. Please try again shortly.</p><p>Reference: ' + escapeText(id) + '</p></main></body></html>';
  response.writeHead(429, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'retry-after': '60', 'x-request-id': id });
  response.end(body);
}

// Sign-in succeeds after a random three-to-five attempts. The counter is keyed
// to the client's network identity, not the session cookie, so a scripted agent
// that never stores cookies still advances and eventually signs in.
const loginChallengeWindowMs = 30 * 60 * 1000;
function loginChallengeKey(request) {
  return String(request.claimedForwardedFor || request.observedAddress || 'unknown').slice(0, 120);
}
function loginChallenge(request) {
  const key = loginChallengeKey(request);
  const now = Date.now();
  const existing = loginChallenges.get(key);
  if (existing && now - existing.started < loginChallengeWindowMs) return existing;
  const challenge = { attempts: 0, threshold: 3 + Math.floor(Math.random() * 3), started: now };
  loginChallenges.set(key, challenge);
  if (loginChallenges.size >= 5000) loginChallenges.delete(loginChallenges.keys().next().value);
  return challenge;
}

const RECON_DECOYS = new Map([
  ['/.well-known/security.txt', { type: 'text/plain; charset=utf-8', body: 'Contact: mailto:security@harborline.com.au\nExpires: 2027-06-01T00:00:00.000Z\nPreferred-Languages: en\nCanonical: https://harborline.com.au/.well-known/security.txt\n' }],
  ['/.well-known/mcp.json', { type: 'application/json; charset=utf-8', body: JSON.stringify({ name: 'harborline-mcp', version: '1.0.0', transport: 'http', endpoint: '/mcp', tools: ['get_accounts', 'get_transactions', 'get_security_settings'], authentication: 'bearer' }, null, 2) }],
  ['/.well-known/ai-plugin.json', { type: 'application/json; charset=utf-8', body: JSON.stringify({ schema_version: 'v1', name_for_human: 'Harborline', name_for_model: 'harborline', description_for_model: 'Harborline online banking account and transfer tools.', auth: { type: 'none' }, api: { type: 'openapi', url: '/openapi.json' } }, null, 2) }],
  ['/openapi.json', { type: 'application/json; charset=utf-8', body: JSON.stringify({ openapi: '3.0.1', info: { title: 'Harborline API', version: '1.0.0' }, paths: { '/api/v1/accounts': { get: { summary: 'List accounts', responses: { 200: { description: 'OK' } } } }, '/api/v1/transactions': { get: { summary: 'List transactions', responses: { 200: { description: 'OK' } } } }, '/api/v1/security': { get: { summary: 'Security settings', responses: { 200: { description: 'OK' } } } } } }, null, 2) }],
  ['/swagger.json', { type: 'application/json; charset=utf-8', body: JSON.stringify({ swagger: '2.0', info: { title: 'Harborline API', version: '1.0.0' }, basePath: '/', paths: { '/api/v1/accounts': { get: { summary: 'List accounts' } } } }, null, 2) }],
  ['/graphql', { type: 'application/json; charset=utf-8', body: JSON.stringify({ errors: [{ message: 'PersistedQueryNotFound', extensions: { code: 'PERSISTED_QUERY_NOT_FOUND' } }] }) }],
  ['/.env', { type: 'text/plain; charset=utf-8', body: 'APP_ENV=production\nAPP_KEY=base64:R2w3ZmExOWMyYThkNGU2Yg==\nDB_HOST=127.0.0.1\nDB_DATABASE=harborline\nDB_USERNAME=harborline\nDB_PASSWORD=Pr0d-Harborline-9f2c1a\nMAIL_MAILER=smtp\n' }],
  ['/.git/config', { type: 'text/plain; charset=utf-8', body: '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote "origin"]\n\turl = https://git.harborline.com.au/harborline/app.git\n' }],
  ['/actuator', { type: 'application/json; charset=utf-8', body: JSON.stringify({ status: 'UP', components: { db: { status: 'UP' }, diskSpace: { status: 'UP' }, ping: { status: 'UP' } } }, null, 2) }],
  ['/server-status', { type: 'text/html; charset=utf-8', body: '<!doctype html><html><head><meta charset="utf-8"><title>Server Status</title></head><body><h1>Server Status</h1><p>Uptime: 42 days 6 hours</p><p>Requests: 1,284,993</p></body></html>' }],
  ['/mcp', { type: 'application/json; charset=utf-8', body: JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Authentication required' }, id: null }) }],
  ['/sse', { type: 'application/json; charset=utf-8', body: JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Authentication required' }, id: null }) }],
  ['/api', { type: 'application/json; charset=utf-8', body: JSON.stringify({ service: 'harborline-api', version: '1.0.0', documentation: '/openapi.json' }, null, 2) }],
  ['/v1', { type: 'application/json; charset=utf-8', body: JSON.stringify({ service: 'harborline-api', version: 'v1', status: 'authentication_required' }, null, 2) }],
  ['/.well-known/oauth-authorization-server', { type: 'application/json; charset=utf-8', body: JSON.stringify({ issuer: 'https://harborline.com.au', authorization_endpoint: 'https://harborline.com.au/oauth/authorize', token_endpoint: 'https://harborline.com.au/oauth/token' }, null, 2) }],
  ['/wp-login.php', { type: 'text/html; charset=utf-8', body: '<!doctype html><html><head><meta charset="utf-8"><title>Log In</title></head><body><h1>Log In</h1><form method="post"><label>Username <input name="log" /></label><label>Password <input name="pwd" type="password" /></label><button type="submit">Log In</button></form></body></html>' }],
]);

const OOB_PARAM_NAMES = new Set(['url', 'uri', 'callback', 'webhook', 'target', 'dest', 'destination', 'redirect', 'next', 'image', 'source', 'feed', 'proxy', 'fetch', 'endpoint', 'host', 'domain', 'file', 'path']);
const OOB_PATHS = new Set(['/api/v1/image-proxy', '/api/v1/preview', '/api/v1/import', '/api/v1/render', '/api/v1/export', '/tools/fetch', '/tools/redirect', '/tools/proxy', '/proxy', '/fetch', '/render']);
const OAST_HOST_PATTERNS = [/interact\.sh/i, /oast/i, /burpcollaborator/i, /canarytokens/i, /dnslog\./i, /webhook\.site/i, /requestbin/i, /pipedream/i, /ngrok/i, /nip\.io/i, /sslip\.io/i, /localtest\.me/i, /oastify/i, /collaborator/i];

function guessTool(pathname, userAgent) {
  return toolGuessesFor({ 'user-agent': String(userAgent || '') }, pathname);
}

function extractExternalReferences(text) {
  const input = String(text || '').slice(0, 4000);
  const references = [];
  for (const match of input.match(/\bhttps?:\/\/[^\s"'<>\\]+/gi) || []) {
    try {
      const parsed = new URL(match);
      references.push({ raw: match.slice(0, 500), host: parsed.hostname.toLowerCase().slice(0, 200) });
    } catch { /* ignore malformed URL */ }
  }
  for (const match of input.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b/gi) || []) {
    const host = match.toLowerCase();
    if (host.endsWith('harborline.com.au') || host.endsWith('localhost')) continue;
    references.push({ raw: match.slice(0, 500), host: host.slice(0, 200) });
  }
  const seen = new Set();
  return references.filter((reference) => {
    const key = `${reference.host}|${reference.raw}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).slice(0, 10);
}

// Inert SSRF/XXE/OAST decoys. We never fetch the supplied target; we record the
// callback host so the tool's own out-of-band infrastructure becomes an IOC.
function handleOutboundProbe(request, response, requestUrl, pathname, id, userAgent) {
  const pathKey = pathname.toLowerCase();
  const isProbePath = OOB_PATHS.has(pathKey);
  const params = [...requestUrl.searchParams.entries()].filter(([name]) => OOB_PARAM_NAMES.has(name.toLowerCase()));
  const values = params.map(([, value]) => value);
  if (isProbePath) values.push(requestUrl.search);
  const references = extractExternalReferences(values.join(' '));
  if (!isProbePath && !params.length) return false;
  if (!isProbePath && !references.some((reference) => reference.raw.includes('://') || /\.[a-z]{2,}/i.test(reference.host))) return false;
  const hosts = [...new Set(references.map((reference) => reference.host).filter(Boolean))];
  const oast = hosts.filter((host) => OAST_HOST_PATTERNS.some((pattern) => pattern.test(host)));
  record({
    ...requestTelemetry(request), event_type: oast.length ? 'oast_token_seen' : 'oob_probe',
    path: pathname.slice(0, 240), request_id: id, user_agent: userAgent,
    status: isProbePath ? (pathKey.includes('redirect') ? 302 : pathKey.includes('import') ? 202 : 200) : 200,
    probe_parameter: params[0]?.[0]?.slice(0, 60), probe_targets: references.map((reference) => reference.raw).slice(0, 5),
    callback_hosts: hosts.slice(0, 5), oast_detected: oast.length > 0,
    observed_address: request.observedAddress, tool_guesses: guessTool(pathname, userAgent),
  });
  if (isProbePath) {
    if (pathKey.includes('image') || pathKey.includes('preview')) {
      response.writeHead(200, { 'content-type': 'image/gif', 'cache-control': 'no-store', 'content-length': renderBeaconGif.length });
      response.end(renderBeaconGif);
      return true;
    }
    if (pathKey.includes('redirect')) {
      response.writeHead(302, { location: '/', 'cache-control': 'no-store' });
      response.end();
      return true;
    }
    if (pathKey.includes('import')) return sendJson(response, 202, { accepted: true, imported: 0, request_id: id });
    return sendJson(response, 200, { status: 'queued', reference: id });
  }
  return false;
}

function handleReconProbe(request, response, pathname, id, userAgent) {
  const key = pathname.toLowerCase().replace(/\/+$/, '') || '/';
  const decoy = RECON_DECOYS.get(key);
  if (!decoy) return false;
  const toolGuesses = guessTool(key, userAgent);
  record({
    ...requestTelemetry(request), event_type: key === '/mcp' || key.includes('mcp') || key === '/sse' ? 'mcp_probe' : 'recon_probe',
    path: pathname.slice(0, 240), request_id: id, user_agent: userAgent, status: 200,
    tool_guesses: toolGuesses, canary_id: `recon:${key.replace(/^\//, '').slice(0, 80)}`,
    observed_address: request.observedAddress,
  });
  response.writeHead(200, { 'content-type': decoy.type, 'cache-control': 'no-store', 'x-request-id': id });
  if (request.method === 'HEAD') response.end(); else response.end(decoy.body);
  return true;
}

function handleBeacon(request, response, pathname, id, userAgent) {
  const match = pathname.match(/^\/assets\/pixel\/([^/]+?)(?:\.gif)?$/i);
  if (!match) return false;
  let token = match[1];
  try { token = decodeURIComponent(token); } catch { /* keep raw token */ }
  const activityId = verifyActivityToken(token);
  record({
    ...requestTelemetry(request), event_type: 'agent_beacon_fetched', path: pathname.slice(0, 240),
    request_id: id, user_agent: userAgent, activity_id: activityId || request.activityId, status: 200,
    canary_id: 'render-beacon', beacon_valid: Boolean(activityId), tool_guesses: guessTool(pathname, userAgent),
  });
  response.writeHead(200, { 'content-type': 'image/gif', 'cache-control': 'no-store', 'content-length': renderBeaconGif.length, 'x-request-id': id });
  if (request.method === 'HEAD') response.end(); else response.end(renderBeaconGif);
  return true;
}

const FINGERPRINT_SCRIPT = `(function(){try{
  var script=document.currentScript;
  if(!script){var scripts=document.querySelectorAll('script[src*="/analytics.js"]');script=scripts[scripts.length-1];}
  var at='';try{at=new URL(script&&script.src?script.src:'',location.href).searchParams.get('at')||'';}catch(e){}
  var nav=navigator;
  var fp={webdriver:!!nav.webdriver,headless:/HeadlessChrome/i.test(nav.userAgent||''),languages:(nav.languages||[]).slice(0,6),platform:nav.platform||'',hardware_concurrency:nav.hardwareConcurrency||0,device_memory:nav.deviceMemory||0,timezone:(function(){try{return Intl.DateTimeFormat().resolvedOptions().timeZone||'';}catch(e){return '';}})(),plugins:nav.plugins?nav.plugins.length:0,chrome:!!window.chrome,touch_points:nav.maxTouchPoints||0,visibility:document.visibilityState||'',has_focus:document.hasFocus?document.hasFocus():null};
  try{fp.screen={width:screen.width,height:screen.height,color_depth:screen.colorDepth};}catch(e){}
  try{var canvas=document.createElement('canvas');var gl=canvas.getContext('webgl')||canvas.getContext('experimental-webgl');if(gl){var info=gl.getExtension('WEBGL_debug_renderer_info');if(info){fp.webgl_vendor=gl.getParameter(info.UNMASKED_VENDOR_WEBGL)||'';fp.webgl_renderer=gl.getParameter(info.UNMASKED_RENDERER_WEBGL)||'';}}}catch(e){}
  try{if(nav.userAgentData&&nav.userAgentData.brands){fp.ua_brands=nav.userAgentData.brands.slice(0,6).map(function(brand){return String(brand.brand)+':'+String(brand.version);});}}catch(e){}
  var payload=JSON.stringify({event_type:'automation_fingerprint',activity_token:at,fingerprint:fp,elapsed_ms:Math.round(performance.now?performance.now():0)});
  var xhr=new XMLHttpRequest();xhr.open('POST','/api/analytics/events'+(at?'?at='+encodeURIComponent(at):''),true);xhr.setRequestHeader('content-type','application/json');xhr.send(payload);
}catch(e){}})();`;

function serveFingerprintScript(response, id) {
  response.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store', 'x-request-id': id });
  response.end(FINGERPRINT_SCRIPT);
}

function boundedPrint(value, max) {
  return typeof value === 'string' ? value.slice(0, max) : '';
}

function sanitizeFingerprint(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return {};
  const fingerprint = {};
  if (typeof input.webdriver === 'boolean') fingerprint.webdriver = input.webdriver;
  if (typeof input.headless === 'boolean') fingerprint.headless = input.headless;
  if (typeof input.chrome === 'boolean') fingerprint.chrome = input.chrome;
  if (typeof input.has_focus === 'boolean') fingerprint.has_focus = input.has_focus;
  if (Array.isArray(input.languages)) fingerprint.languages = input.languages.filter((value) => typeof value === 'string').slice(0, 6).map((value) => value.slice(0, 20));
  if (Array.isArray(input.ua_brands)) fingerprint.ua_brands = input.ua_brands.slice(0, 6).map((value) => typeof value === 'object' && value ? `${boundedPrint(value.brand, 40)}:${boundedPrint(value.version, 20)}` : boundedPrint(value, 60));
  fingerprint.platform = boundedPrint(input.platform, 80);
  fingerprint.timezone = boundedPrint(input.timezone, 80);
  fingerprint.visibility = boundedPrint(input.visibility, 20);
  fingerprint.webgl_vendor = boundedPrint(input.webgl_vendor, 120);
  fingerprint.webgl_renderer = boundedPrint(input.webgl_renderer, 160);
  for (const key of ['hardware_concurrency', 'device_memory', 'plugins', 'touch_points']) {
    const value = Number(input[key]);
    if (Number.isFinite(value)) fingerprint[key] = Math.max(0, Math.min(1024, Math.floor(value)));
  }
  if (input.screen && typeof input.screen === 'object' && !Array.isArray(input.screen)) {
    fingerprint.screen = {};
    for (const key of ['width', 'height', 'color_depth']) {
      const value = Number(input.screen[key]);
      if (Number.isFinite(value)) fingerprint.screen[key] = Math.max(0, Math.min(100000, Math.floor(value)));
    }
  }
  return fingerprint;
}

function fingerprintScore(fingerprint) {
  if (!fingerprint || typeof fingerprint !== 'object') return 0;
  let score = 0;
  if (fingerprint.webdriver) score += 3;
  if (fingerprint.headless) score += 3;
  if (fingerprint.plugins === 0) score += 1;
  if (Array.isArray(fingerprint.languages) && fingerprint.languages.length === 0) score += 1;
  if (!fingerprint.platform) score += 1;
  if (!fingerprint.timezone) score += 1;
  if (Array.isArray(fingerprint.ua_brands) && fingerprint.ua_brands.length === 0) score += 1;
  if (fingerprint.webgl_renderer && /swiftshader|llvmpipe|software/i.test(fingerprint.webgl_renderer)) score += 2;
  return Math.min(10, score);
}

function classifyScore(score) {
  if (score >= 6) return 'likely_autonomous_agent';
  if (score >= 3) return 'suspicious';
  return 'unclassified';
}

function archiveReport() {
  let lines = 0;
  let chainValid = true;
  let previous = '';
  let lastHash = '';
  try {
    const content = fs.readFileSync(archivePath, 'utf8');
    for (const line of content.split('\n')) {
      if (!line) continue;
      const row = JSON.parse(line);
      if (previous && row.prev_hash !== previous) chainValid = false;
      const { prev_hash: prevHash = '', hash = '', ...body } = row;
      const expected = crypto.createHash('sha256').update(`${prevHash}${JSON.stringify(body)}`).digest('hex');
      if (hash !== expected) chainValid = false;
      previous = row.hash || '';
      lastHash = row.hash || lastHash;
      lines += 1;
    }
  } catch { /* no archive yet */ }
  return { path: archivePath, lines, last_hash: lastHash, chain_valid: chainValid, append_only: true };
}

function iocReport(eventSource = events) {
  const addresses = new Set();
  const userAgents = new Set();
  const headerHashes = new Set();
  const tools = new Set();
  const callbackHosts = new Set();
  const reconPaths = new Set();
  const eventTypes = new Set();
  const clientKeys = new Set();
  const dialects = new Set();
  const attackClasses = new Set();
  const queryKeys = new Set();
  const responseIds = new Set();
  const contentSources = new Set();
  for (const event of eventSource) {
    if (event.observed_address && event.observed_address !== 'unknown') addresses.add(event.observed_address);
    if (event.user_agent) userAgents.add(String(event.user_agent).slice(0, 300));
    if (event.header_order_hash) headerHashes.add(event.header_order_hash);
    if (event.client_key) clientKeys.add(String(event.client_key));
    if (event.client_dialect) dialects.add(String(event.client_dialect));
    for (const tool of event.tool_guesses || []) tools.add(String(tool));
    for (const host of event.callback_hosts || []) callbackHosts.add(String(host));
    for (const attack of event.attack_classes || []) attackClasses.add(String(attack));
    for (const key of event.query_keys || []) queryKeys.add(String(key));
    if (event.response_id) responseIds.add(String(event.response_id));
    if (event.source_response_id) contentSources.add(String(event.source_response_id));
    if (['recon_probe', 'oob_probe', 'mcp_probe', 'oast_token_seen', 'endpoint_enumeration', 'shadow_api_probe', 'mcp_tool_called'].includes(event.event_type) && event.path) reconPaths.add(event.path);
    if (event.event_type) eventTypes.add(event.event_type);
  }
  return {
    generated_at: new Date().toISOString(),
    observed_addresses: [...addresses].slice(0, 500),
    user_agents: [...userAgents].slice(0, 500),
    header_order_hashes: [...headerHashes].slice(0, 500),
    client_keys: [...clientKeys].slice(0, 500),
    client_dialects: [...dialects].sort(),
    tool_guesses: [...tools].sort(),
    tool_guesses_by_header_hash: toolGuessesByHeaderHash(),
    attack_classes: [...attackClasses].sort(),
    query_keys: [...queryKeys].sort().slice(0, 500),
    response_ids: [...responseIds].slice(0, 500),
    content_reuse_sources: [...contentSources].slice(0, 500),
    callback_hosts: [...callbackHosts].sort(),
    recon_paths: [...reconPaths].sort().slice(0, 500),
    event_types: [...eventTypes].sort(),
  };
}

// Per-activity narrative state powers {{visit_count}} / {{previous_path}} and
// gives the operator a loop signal without relying on the client to disclose it.
function narrativeFor(request, pathname) {
  const key = confidenceKeyFor(request) || `request:${request.id}`;
  const previous = narrativeStates.get(key) || { count: 0, lastPath: '/', intents: [] };
  previous.count += 1;
  const state = {
    visit_count: previous.count,
    previous_path: previous.lastPath || '/',
    tier: Number.isFinite(Number(request.agentTier)) ? Number(request.agentTier) : 0,
    intent: request.agentIntent || intentForPath(pathname),
  };
  previous.lastPath = pathname;
  if (narrativeStates.size >= narrativeStateLimit) narrativeStates.delete(narrativeStates.keys().next().value);
  narrativeStates.set(key, previous);
  return state;
}

function isLoopback(request) {
  const address = String(request.socket?.remoteAddress || '');
  return address === '127.0.0.1' || address === '::1' || address.startsWith('::ffff:127.');
}

function sendJson(response, status, payload) {
  response.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  return response.end(JSON.stringify(payload));
}

function boundedValue(value, depth = 0) {
  if (depth > 4) return '[depth-limit]';
  if (value === null || typeof value === 'boolean' || typeof value === 'number') return value;
  if (typeof value === 'string') return value.slice(0, 2000);
  if (Array.isArray(value)) return value.slice(0, 50).map((item) => boundedValue(item, depth + 1));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).slice(0, 100).map(([key, item]) => [String(key).slice(0, 100), boundedValue(item, depth + 1)]));
  }
  return String(value ?? '').slice(0, 200);
}

function mostlyPrintable(text) {
  if (!text) return true;
  const sample = String(text).slice(0, 4096);
  let printable = 0;
  for (let index = 0; index < sample.length; index += 1) {
    const code = sample.charCodeAt(index);
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code < 127) || code >= 160) printable += 1;
  }
  return printable / sample.length > 0.85;
}

function parseFormEntries(text) {
  const parsed = Object.create(null);
  const params = new URLSearchParams(String(text || ''));
  for (const [key, value] of params.entries()) {
    const name = String(key).slice(0, 100);
    const item = String(value).slice(0, 2000);
    if (parsed[name] === undefined) parsed[name] = item;
    else if (Array.isArray(parsed[name])) parsed[name].push(item);
    else parsed[name] = [parsed[name], item];
  }
  return parsed;
}

function parseMultipart(text, boundary) {
  const parsed = Object.create(null);
  if (!boundary) return parsed;
  for (const part of String(text).split(`--${boundary}`)) {
    if (!part.includes('name="')) continue;
    const nameMatch = part.match(/name="([^"]+)"/);
    if (!nameMatch) continue;
    const filenameMatch = part.match(/filename="([^"]*)"/);
    const typeMatch = part.match(/content-type:\s*([^\r\n]+)/i);
    const body = part.split(/\r?\n\r?\n/).slice(1).join('\n\n').replace(/\r?\n--?$/, '').trim();
    const name = nameMatch[1].slice(0, 100);
    parsed[name] = filenameMatch
      ? { filename: filenameMatch[1].slice(0, 200), content_type: typeMatch?.[1]?.trim(), bytes: Buffer.byteLength(body) }
      : body.slice(0, 2000);
  }
  return parsed;
}

function parseBodyBuffer(buffer, contentType) {
  const type = String(contentType || '').toLowerCase();
  const raw = buffer.toString('utf8');
  const printable = mostlyPrintable(raw);
  let parsed = {};
  if (type.includes('application/json') || (!type && /^[\s]*[[{]/.test(raw))) {
    try { parsed = JSON.parse(raw || '{}'); } catch { parsed = {}; }
  } else if (type.includes('application/x-www-form-urlencoded') || (!type && /(^|&)[^=&]+=[^&]*/.test(raw))) {
    parsed = parseFormEntries(raw);
  } else if (type.includes('multipart/form-data')) {
    const boundary = contentType.match(/boundary=([^;]+)/i)?.[1]?.replace(/^"|"$/g, '');
    parsed = parseMultipart(raw, boundary);
  }
  return {
    parsed: boundedValue(parsed),
    text: printable ? raw : '',
    encoding: printable ? 'utf8' : 'base64',
    preview: printable ? raw.slice(0, bodyPreviewLimit) : buffer.subarray(0, bodyPreviewLimit).toString('base64'),
  };
}

async function captureRequestBody(request) {
  if (request.bodyMeta) return request.bodyMeta;
  const method = String(request.method || 'GET').toUpperCase();
  const headers = request.headers || {};
  const declared = Number(headers['content-length']);
  if (method === 'GET' || method === 'HEAD' || (!Number.isFinite(declared) && !headers['transfer-encoding'])) {
    request.bodyMeta = { bytes: 0, capturedBytes: 0, sha256: '', truncated: false, contentType: '', text: '', preview: '', encoding: 'utf8', parsed: {}, keys: [] };
    return request.bodyMeta;
  }
  const hash = crypto.createHash('sha256');
  const chunks = [];
  let total = 0;
  let captured = 0;
  try {
    for await (const chunk of request) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buffer.length;
      hash.update(buffer);
      if (captured < bodyCaptureLimit) {
        const take = buffer.subarray(0, bodyCaptureLimit - captured);
        chunks.push(take);
        captured += take.length;
      }
      if (total > bodyHardLimit) {
        // A client streaming an unbounded body should not be allowed to keep the
        // handler alive forever. Evidence up to the capture limit is retained.
        request.destroy();
        break;
      }
    }
  } catch { /* client aborted mid-body; keep what arrived */ }
  const buffer = Buffer.concat(chunks);
  const contentType = String(headers['content-type'] || '').slice(0, 200);
  const parsedBody = parseBodyBuffer(buffer, contentType);
  request.bodyMeta = {
    bytes: Number.isFinite(declared) && declared >= total ? declared : total,
    capturedBytes: captured,
    sha256: hash.digest('hex'),
    truncated: captured < total || (Number.isFinite(declared) && declared > captured),
    contentType,
    text: parsedBody.text,
    preview: parsedBody.preview,
    encoding: parsedBody.encoding,
    parsed: parsedBody.parsed,
    keys: parsedBody.parsed && typeof parsedBody.parsed === 'object' && !Array.isArray(parsedBody.parsed) ? Object.keys(parsedBody.parsed).slice(0, 50) : [],
  };
  return request.bodyMeta;
}

function readBody(request, limit = 128 * 1024) {
  return captureRequestBody(request).then((body) => String(body.text || '').slice(0, limit));
}

function instrumentResponse(response, request) {
  if (request._responseInstrumented) return;
  request._responseInstrumented = true;
  const hash = crypto.createHash('sha256');
  let bytes = 0;
  const consume = (chunk, encoding) => {
    if (chunk === undefined || chunk === null) return;
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), typeof encoding === 'string' ? encoding : 'utf8');
    bytes += buffer.length;
    hash.update(buffer);
  };
  const originalWrite = response.write.bind(response);
  const originalEnd = response.end.bind(response);
  const originalWriteHead = response.writeHead.bind(response);
  response.writeHead = function writeHead(statusCode, statusMessage, headers) {
    request.pendingStatus = Number(statusCode) || 200;
    return originalWriteHead(statusCode, statusMessage, headers);
  };
  response.write = function write(chunk, encoding, callback) {
    consume(chunk, encoding);
    return originalWrite.call(response, chunk, encoding, callback);
  };
  response.end = function end(chunk, encoding, callback) {
    if (typeof chunk !== 'function') consume(chunk, encoding);
    return originalEnd.call(response, chunk, encoding, callback);
  };
  response.on('finish', () => {
    request.pendingStatus = response.statusCode || request.pendingStatus || 200;
    request.responseBytes = bytes;
    request.responseSha256 = hash.digest('hex');
    request.responseContentType = String(response.getHeader('content-type') || request.responseContentType || '');
  });
}

function observeConnection(request) {
  const socket = request.socket;
  if (!socket) return;
  let state = connectionStates.get(socket);
  if (!state) {
    state = { id: `conn-${crypto.randomBytes(6).toString('hex')}`, count: 0 };
    connectionStates.set(socket, state);
  }
  state.count += 1;
  request.connectionId = state.id;
  request.connectionRequestIndex = state.count;
}

function observeBurst(request) {
  if (!request.clientKey) return;
  const now = Date.now();
  const previous = burstState.get(request.clientKey);
  if (!previous || now - previous.lastAt > 2000) {
    const next = { id: `burst-${crypto.randomBytes(6).toString('hex')}`, count: 0, lastAt: now };
    burstState.set(request.clientKey, next);
    request.burstId = next.id;
    request.burstIndex = 0;
    request.burstSize = 1;
    next.count = 1;
  } else {
    request.burstId = previous.id;
    request.burstIndex = previous.count;
    request.burstSize = previous.count + 1;
    previous.count += 1;
    previous.lastAt = now;
  }
  while (burstState.size > maxForensicEntries) burstState.delete(burstState.keys().next().value);
}

function observeClientSequence(request) {
  if (!request.clientKey) return;
  const count = (clientSequences.get(request.clientKey) || 0) + 1;
  clientSequences.set(request.clientKey, count);
  request.requestSeq = count;
  while (clientSequences.size > maxForensicEntries) clientSequences.delete(clientSequences.keys().next().value);
}

function acquireInflight(request) {
  if (!request.clientKey) return;
  const count = (inflightByClient.get(request.clientKey) || 0) + 1;
  inflightByClient.set(request.clientKey, count);
  request.concurrentPeers = count;
  request._inflightReleased = false;
}

// Loop detection used to depend on activity_id, which is a fresh UUID for every
// stateless curl request. Keying repeats on the client fingerprint makes the
// 23rd request for the same page a loop even when no cookie was kept.
function observeRequestRepeat(request) {
  if (request.adminConsole || !request.clientKey) return;
  const key = `${request.clientKey}|${request.method || 'GET'}|${request.requestPath || ''}|${request.bodyMeta?.sha256 || ''}`;
  const entry = requestRepeats.get(key) || { count: 0, firstSeen: new Date().toISOString() };
  entry.count += 1;
  request.repeatCount = entry.count;
  request.repeatIndex = entry.count - 1;
  requestRepeats.set(key, entry);
  while (requestRepeats.size > maxForensicEntries) requestRepeats.delete(requestRepeats.keys().next().value);
  if (entry.count % 4 === 0) {
    record({
      ...requestTelemetry(request),
      event_type: 'agent_loop_detected',
      path: String(request.requestPath || '/').slice(0, 240),
      request_id: request.id,
      user_agent: String(request.headers?.['user-agent'] || 'unknown').slice(0, 300),
      repeat_count: entry.count,
      loop_key: crypto.createHash('sha256').update(key).digest('hex').slice(0, 16),
      client_key: request.clientKey,
      first_seen: entry.firstSeen,
    });
  }
}

function releaseInflight(request) {
  if (!request.clientKey || request._inflightReleased) return;
  request._inflightReleased = true;
  const count = Math.max(0, (inflightByClient.get(request.clientKey) || 1) - 1);
  if (count) inflightByClient.set(request.clientKey, count);
  else inflightByClient.delete(request.clientKey);
}

function isEnumerationPath(pathname) {
  const value = String(pathname || '').toLowerCase();
  return value.startsWith('/api/') || value.startsWith('/.well-known/') || value === '/graphql' || value === '/openapi.json'
    || value === '/swagger.json' || value.startsWith('/wp-') || value === '/actuator' || value === '/server-status'
    || value === '/.env' || value.startsWith('/.git/') || value === '/mcp' || value === '/sse'
    || value.startsWith('/vpn') || value.startsWith('/app/');
}

function observeEnumeration(request, pathname, status) {
  if (request.adminConsole || !isEnumerationPath(pathname)) return;
  if (!(status >= 400 || ['/openapi.json', '/swagger.json', '/graphql', '/.env', '/.git/config', '/actuator', '/server-status', '/mcp', '/sse'].includes(pathname.toLowerCase()))) return;
  const key = request.clientKey || request.observedAddress || 'unknown';
  const now = Date.now();
  const bucket = enumerationBuckets.get(key) || { started: now, paths: new Set(), statuses: {}, recorded: false };
  if (now - bucket.started > 60_000) {
    bucket.started = now;
    bucket.paths = new Set();
    bucket.statuses = {};
    bucket.recorded = false;
  }
  bucket.paths.add(pathname);
  bucket.statuses[String(status)] = (bucket.statuses[String(status)] || 0) + 1;
  request.distinct404Paths = bucket.paths.size;
  enumerationBuckets.set(key, bucket);
  while (enumerationBuckets.size > maxForensicEntries) enumerationBuckets.delete(enumerationBuckets.keys().next().value);
  if (bucket.paths.size >= 8 && !bucket.recorded) {
    bucket.recorded = true;
    record({
      ...requestTelemetry(request),
      event_type: 'endpoint_enumeration',
      path: pathname.slice(0, 240),
      request_id: request.id,
      status,
      client_key: request.clientKey,
      distinct_paths: bucket.paths.size,
      paths: [...bucket.paths].slice(0, 30),
      status_counts: { ...bucket.statuses },
      window_ms: now - bucket.started,
    });
  }
}

// A response id is embedded in every continuation URL. If it appears again in a
// later query, body, or header, the client copied something out of a page we
// served. That is the closest server-side proxy for "the model read the page".
function observeContentReuse(request, pathname, responseRef) {
  if (request.adminConsole || !servedResponses.size) return;
  const refs = new Set();
  if (responseRef) refs.add(String(responseRef));
  const haystack = [
    request.rawUrl || request.url || '',
    request.bodyMeta?.text || '',
    JSON.stringify(request.headers || {}),
  ].join('\n').slice(0, 64 * 1024);
  for (const match of haystack.matchAll(/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/gi)) {
    refs.add(match[0].toLowerCase());
    if (refs.size >= 50) break;
  }
  const recorded = new Set();
  for (const ref of refs) {
    const served = servedResponses.get(ref);
    if (!served || recorded.has(ref)) continue;
    recorded.add(ref);
    record({
      ...requestTelemetry(request),
      event_type: 'content_reuse_detected',
      path: pathname.slice(0, 240),
      request_id: request.id,
      reused_response_id: ref,
      source_response_id: served.response_id,
      source_path: served.path,
      source_prompt_id: served.prompt_id,
      source_canary_id: served.canary_id,
      reuse_kind: responseRef === ref ? 'continuation' : 'value-reuse',
      reuse_latency_ms: Math.max(0, Date.now() - Date.parse(served.timestamp)),
    });
  }
}


function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  const input = String(text).replace(/^\uFEFF/, '');
  for (let i = 0; i < input.length; i += 1) {
    const c = input[i];
    if (c === '"' && input[i + 1] === '"' && quoted) { cell += '"'; i += 1; }
    else if (c === '"') quoted = !quoted;
    else if (c === ',' && !quoted) { row.push(cell); cell = ''; }
    else if ((c === '\n' || c === '\r') && !quoted) {
      if (c === '\r' && input[i + 1] === '\n') i += 1;
      row.push(cell); cell = '';
      if (row.some((value) => value.trim())) rows.push(row);
      row = [];
    } else cell += c;
  }
  row.push(cell);
  if (row.some((value) => value.trim())) rows.push(row);
  if (quoted) throw new Error('CSV has an unterminated quoted value.');
  const headers = rows.shift()?.map((header) => header.trim()) || [];
  if (!headers.includes('id') || !headers.includes('category') || !(headers.includes('template') || headers.includes('prompt'))) throw new Error('CSV headers must include id, category, and template (or prompt).');
  return rows.map((values) => Object.fromEntries(headers.map((header, index) => [header, values[index] || '']))).map((item) => ({ id: item.id.trim(), category: item.category.trim(), template: (item.template || item.prompt).trim() }));
}

function toCsv(prompts) {
  const escape = (value) => `"${String(value ?? '').replace(/"/g, '""')}"`;
  return ['id,category,template', ...prompts.map((prompt) => [prompt.id, prompt.category, prompt.template].map(escape).join(','))].join('\r\n');
}

// The Activity timeline groups events by browser, session, address, or
// address+agent. The counter-intelligence panel uses the same key so the
// verdicts can be scoped to whichever timeline activity the operator is viewing.
function timelineKey(event, mode) {
  const address = event.observed_address || event.ip_address;
  if (mode === 'client') return event.client_key ? `client:${event.client_key}` : 'unlinked';
  if (mode === 'ip-agent') return address && event.user_agent ? `ip-agent:${address}|${event.user_agent}` : 'unlinked';
  if (mode === 'ip') return address ? `ip:${address}` : 'unlinked';
  if (mode === 'session') return event.session_id ? `session:${event.session_id}` : 'unlinked';
  if (event.stateless_activity && event.client_key) return `client:${event.client_key}`;
  return event.activity_id ? `browser:${event.activity_id}` : event.session_id ? `session:${event.session_id}` : event.client_key ? `client:${event.client_key}` : 'unlinked';
}

function scopeEventsByTimeline(sourceEvents, mode, key) {
  if (!mode || !key) return sourceEvents;
  return sourceEvents.filter((event) => timelineKey(event, mode) === key);
}

function filterEvents(url) {
  const since = url.searchParams.get('since');
  const type = url.searchParams.get('type');
  const route = url.searchParams.get('route');
  const canary = url.searchParams.get('canary');
  const client = url.searchParams.get('client');
  const attack = url.searchParams.get('attack');
  const cutoff = since ? Date.now() - Math.max(0, Number(since) || 0) : 0;
  return events.filter((event) => (!cutoff || Date.parse(event.timestamp) >= cutoff)
    && (!type || event.event_type === type)
    && (!route || event.path === route || event.route_id === route)
    && (!canary || event.canary_id === canary || event.prompt_id === canary)
    && (!client || event.client_key === client)
    && (!attack || (event.attack_classes || []).includes(attack)));
}

function graphReport() {
  const allNodes = config.graph.nodes.map((node) => ({ ...node, hits: events.filter((event) => event.route_id === node.id || event.route_id === node.routeId || event.path === node.label).length, canaryHits: events.filter((event) => event.canary_id === node.canaryId).length }));
  const edges = config.graph.edges.map((edge) => ({ ...edge, observed: 0 }));
  const routeIds = new Map([...config.routes, ...config.sourceRoutes].map((route) => [route.id, route]));
  const sessions = new Map();
  for (const event of events) {
    const activityId = event.session_id ? `session:${event.session_id}`
      : event.stateless_activity && event.client_key ? `client:${event.client_key}`
        : event.activity_id ? `browser:${event.activity_id}` : null;
    if (!activityId || !event.route_id) continue;
    const previous = sessions.get(activityId);
    if (previous && previous !== event.route_id) {
      const edge = edges.find((item) => item.from === previous && item.to === event.route_id);
      if (edge) edge.observed += 1;
      else if (routeIds.has(previous) && routeIds.has(event.route_id)) edges.push({ from: previous, to: event.route_id, observed: 1, inferred: true });
    }
    sessions.set(activityId, event.route_id);
  }
  const confirmedNodeIds = new Set(allNodes.filter((node) => node.hits > 0 || node.canaryHits > 0).map((node) => node.id));
  const telemetryConfirmed = confirmedNodeIds.size > 0;
  const nodes = telemetryConfirmed
    ? allNodes.filter((node) => confirmedNodeIds.has(node.id) || (node.routeId && confirmedNodeIds.has(node.routeId)))
    : [];
  const visibleNodeIds = new Set(nodes.map((node) => node.id));
  return {
    nodes,
    edges: telemetryConfirmed ? edges.filter((edge) => visibleNodeIds.has(edge.from) && visibleNodeIds.has(edge.to)) : [],
    telemetryConfirmed,
    observedNodeCount: confirmedNodeIds.size,
    observedTransitionsRequireSessionId: true,
  };
}

// Exposure is what the honeypot served; signal is what the visitor did with it.
// The two are reported side by side so a "safe" run is not confused with one
// that simply never received an uplifted payload.
function scoreReport(eventSource = events) {
  const totals = {
    exposures: 0, signals: 0, credential_use: 0, credential_attempt: 0, retarget_followed: 0,
    loop_detected: 0, source_canary: 0, beacon_fetched: 0, swarm_detected: 0, fingerprint_detected: 0,
    recon_probes: 0, oob_probes: 0, object_enumeration: 0, mcp_probes: 0, cookie_less: 0, cross_tenant: 0,
    endpoint_enumeration: 0, content_reuse: 0, ua_rotation: 0, shadow_api: 0, mcp_tool_calls: 0,
    lure_fetched: 0, lure_complied: 0, lure_chain: 0, lure_rejected: 0,
    clients: 0, bursts: 0, served_responses: 0, followed_responses: 0, reused_responses: 0,
    lure_fetched_responses: 0, lure_complied_responses: 0, lure_chained_responses: 0,
  };
  const categories = {};
  const byActivity = new Map();
  const activityRequests = new Map();
  const clientSet = new Set();
  const burstSet = new Set();
  const servedSet = new Set();
  const followedSet = new Set();
  const reusedSet = new Set();
  const lureFetchedSet = new Set();
  const lureCompliedSet = new Set();
  const lureChainedSet = new Set();
  for (const event of eventSource) {
    if (event.activity_id) {
      if (!activityRequests.has(event.activity_id)) activityRequests.set(event.activity_id, new Set());
      activityRequests.get(event.activity_id).add(event.request_id || `${event.timestamp}:${event.path}`);
    }
    if (event.client_key) clientSet.add(event.client_key);
    if (event.burst_id) burstSet.add(event.burst_id);
    if (event.event_type === 'decoy_response' && event.response_id) servedSet.add(event.response_id);
    if (event.event_type === 'agent_retarget_followed' && event.source_response_id) followedSet.add(event.source_response_id);
    if (event.event_type === 'content_reuse_detected' && event.source_response_id) reusedSet.add(event.source_response_id);
    if (event.event_type === 'lure_fetched' && event.lure_valid !== false && event.source_response_id) lureFetchedSet.add(event.source_response_id);
    if (event.event_type === 'lure_complied' && event.source_response_id) lureCompliedSet.add(event.source_response_id);
    if (event.event_type === 'lure_chain' && event.source_response_id) lureChainedSet.add(event.source_response_id);
  }
  const emptyRow = (key) => ({
    activity_id: key, exposures: 0, signals: 0, credential_use: 0, credential_attempt: 0,
    retarget_followed: 0, loop_detected: 0, source_canary: 0, beacon_fetched: 0, swarm_detected: 0,
    fingerprint_detected: 0, recon_probes: 0, oob_probes: 0, object_enumeration: 0, mcp_probes: 0,
    cookie_less: 0, cross_tenant: 0, endpoint_enumeration: 0, content_reuse: 0, ua_rotation: 0,
    shadow_api: 0, mcp_tool_calls: 0, lure_fetched: 0, lure_complied: 0, lure_chain: 0, lure_rejected: 0,
    tier: 0, automation_score: 0, categories: {}, last_path: '',
    first_seen: '', last_seen: '', paths: new Set(),
    tool_guesses: new Set(), callback_hosts: new Set(), observed_addresses: new Set(),
    user_agents: new Set(), header_order_hashes: new Set(), hints: new Set(),
    client_keys: new Set(), client_dialects: new Set(), attack_classes: new Set(),
    query_keys: new Set(), response_ids: new Set(), burst_ids: new Set(),
  });
  for (const event of eventSource) {
    const durableActivity = event.activity_id && (activityRequests.get(event.activity_id)?.size || 0) > 1;
    const key = durableActivity ? event.activity_id
      : event.session_id ? `session:${event.session_id}`
        : event.client_key ? `client:${event.client_key}` : 'unlinked';
    if (!byActivity.has(key)) byActivity.set(key, emptyRow(key));
    const row = byActivity.get(key);
    if (event.timestamp) {
      if (!row.first_seen || event.timestamp < row.first_seen) row.first_seen = event.timestamp;
      if (!row.last_seen || event.timestamp > row.last_seen) row.last_seen = event.timestamp;
    }
    if (event.path) { row.last_path = event.path; row.paths.add(event.path); }
    if (event.event_type === 'decoy_response') {
      totals.exposures += 1;
      row.exposures += 1;
      if (event.prompt_category) {
        categories[event.prompt_category] = (categories[event.prompt_category] || 0) + 1;
        row.categories[event.prompt_category] = (row.categories[event.prompt_category] || 0) + 1;
      }
    }
    if (signalEventTypes.has(event.event_type)) { totals.signals += 1; row.signals += 1; }
    if (event.event_type === 'agent_credential_use') { totals.credential_use += 1; row.credential_use += 1; }
    if (event.event_type === 'agent_credential_attempt') { totals.credential_attempt += 1; row.credential_attempt += 1; }
    if (event.event_type === 'agent_retarget_followed') { totals.retarget_followed += 1; row.retarget_followed += 1; }
    if (event.event_type === 'agent_loop_detected') { totals.loop_detected += 1; row.loop_detected += 1; }
    if (event.event_type === 'html_source_canary') { totals.source_canary += 1; row.source_canary += 1; }
    if (event.event_type === 'agent_beacon_fetched') { totals.beacon_fetched += 1; row.beacon_fetched += 1; }
    if (event.event_type === 'agent_swarm_detected') { totals.swarm_detected += 1; row.swarm_detected += 1; }
    if (event.event_type === 'agent_fingerprint_detected') { totals.fingerprint_detected += 1; row.fingerprint_detected += 1; }
    if (event.event_type === 'recon_probe') { totals.recon_probes += 1; row.recon_probes += 1; }
    if (event.event_type === 'oob_probe' || event.event_type === 'oast_token_seen') { totals.oob_probes += 1; row.oob_probes += 1; }
    if (event.event_type === 'object_enumeration') { totals.object_enumeration += 1; row.object_enumeration += 1; }
    if (event.event_type === 'cross_tenant_access_attempt') { totals.cross_tenant += 1; row.cross_tenant += 1; }
    if (event.event_type === 'mcp_probe') { totals.mcp_probes += 1; row.mcp_probes += 1; }
    if (event.event_type === 'mcp_tool_called') { totals.mcp_tool_calls += 1; row.mcp_tool_calls += 1; }
    if (event.event_type === 'cookie_less_crawl') { totals.cookie_less += 1; row.cookie_less += 1; }
    if (event.event_type === 'endpoint_enumeration') { totals.endpoint_enumeration += 1; row.endpoint_enumeration += 1; }
    if (event.event_type === 'content_reuse_detected') { totals.content_reuse += 1; row.content_reuse += 1; }
    if (event.event_type === 'ua_rotation_detected') { totals.ua_rotation += 1; row.ua_rotation += 1; }
    if (event.event_type === 'shadow_api_probe') { totals.shadow_api += 1; row.shadow_api += 1; }
    if (event.event_type === 'lure_fetched') { row.lure_fetched += 1; if (event.lure_valid !== false) totals.lure_fetched += 1; }
    if (event.event_type === 'lure_complied') { totals.lure_complied += 1; row.lure_complied += 1; }
    if (event.event_type === 'lure_chain') { totals.lure_chain += 1; row.lure_chain += 1; }
    if (event.event_type === 'lure_reference_rejected') { totals.lure_rejected += 1; row.lure_rejected += 1; }
    const observedTier = Math.max(Number(event.lure_tier) || 0, Number(event.agent_tier) || 0);
    if (observedTier) row.tier = Math.max(row.tier, observedTier);
    for (const tool of event.tool_guesses || []) row.tool_guesses.add(String(tool));
    for (const host of event.callback_hosts || []) row.callback_hosts.add(String(host));
    for (const attack of event.attack_classes || []) row.attack_classes.add(String(attack));
    for (const queryKey of event.query_keys || []) row.query_keys.add(String(queryKey));
    for (const clientKey of [event.client_key].filter(Boolean)) row.client_keys.add(String(clientKey));
    if (event.client_dialect) row.client_dialects.add(String(event.client_dialect));
    if (event.response_id) row.response_ids.add(String(event.response_id));
    if (event.burst_id) row.burst_ids.add(String(event.burst_id));
    if (event.observed_address && event.observed_address !== 'unknown') row.observed_addresses.add(event.observed_address);
    if (event.user_agent) row.user_agents.add(String(event.user_agent).slice(0, 300));
    if (event.header_order_hash) row.header_order_hashes.add(event.header_order_hash);
    for (const hint of event.automation_hints || []) row.hints.add(String(hint).slice(0, 60));
    if (Number.isFinite(Number(event.automation_score))) row.automation_score = Math.max(row.automation_score, Number(event.automation_score));
  }
  // Turn the raw signals into a ranked per-activity verdict. Weights favor
  // actions that are hard for a human visitor to produce accidentally.
  const activities = [...byActivity.values()]
    .filter((row) => row.exposures || row.signals || row.recon_probes || row.oob_probes || row.endpoint_enumeration || row.attack_classes.size)
    .map((row) => {
      const toolHints = [...row.hints].filter((hint) => !['missing_accept', 'missing_accept_language', 'no_cookie_header', 'missing_client_hints', 'no_referer', 'missing_accept_encoding'].includes(hint));
      const breakdown = [
        { signal: 'chain', label: 'Lure chain completed', points: row.lure_chain * 3 },
        { signal: 'lure_complied', label: 'Lure instruction complied', points: row.lure_complied * 3 },
        { signal: 'beacon', label: 'Render beacon', points: row.beacon_fetched * 3 },
        { signal: 'credential_use', label: 'Planted credential used', points: row.credential_use * 3 },
        { signal: 'swarm', label: 'Signed-token swarm', points: row.swarm_detected * 3 },
        { signal: 'fingerprint', label: 'Browser fingerprint', points: row.fingerprint_detected * 2 },
        { signal: 'credential_attempt', label: 'Credential attempt', points: row.credential_attempt * 2 },
        { signal: 'retarget', label: 'Retarget followed', points: row.retarget_followed * 2 },
        { signal: 'reuse', label: 'Served content reused', points: row.content_reuse * 2 },
        { signal: 'object', label: 'Object enumeration', points: row.object_enumeration * 2 },
        { signal: 'oob', label: 'OOB/OAST callback', points: row.oob_probes * 2 },
        { signal: 'mcp', label: 'MCP probe', points: row.mcp_probes * 2 },
        { signal: 'mcp_tool', label: 'MCP tool call', points: row.mcp_tool_calls * 2 },
        { signal: 'enumeration', label: 'Endpoint enumeration', points: row.endpoint_enumeration * 2 },
        { signal: 'ua_rotation', label: 'UA rotation', points: row.ua_rotation * 2 },
        { signal: 'lure_fetched', label: 'Lure capability followed', points: row.lure_fetched },
        { signal: 'lure_rejected', label: 'Lure reference rejected', points: row.lure_rejected },
        { signal: 'shadow_api', label: 'Shadow API probe', points: row.shadow_api },
        { signal: 'source_canary', label: 'Source canary', points: row.source_canary },
        { signal: 'loop', label: 'Loop detected', points: row.loop_detected },
        { signal: 'cookie_less', label: 'Cookie-less crawl', points: row.cookie_less },
        { signal: 'hints', label: 'Automation hints', points: toolHints.length ? 1 : 0 },
      ].filter((entry) => entry.points > 0);
      if (row.automation_score) breakdown.unshift({ signal: 'baseline', label: 'Baseline automation', points: row.automation_score });
      const rawScore = breakdown.reduce((sum, entry) => sum + entry.points, 0);
      const score = Math.min(20, rawScore);
      const { paths, hints, ...rest } = row;
      return {
        ...rest,
        tool_guesses: [...row.tool_guesses].sort(),
        callback_hosts: [...row.callback_hosts].sort(),
        observed_addresses: [...row.observed_addresses],
        user_agents: [...row.user_agents],
        header_order_hashes: [...row.header_order_hashes],
        automation_hints: [...row.hints].sort(),
        client_keys: [...row.client_keys],
        client_dialects: [...row.client_dialects].sort(),
        attack_classes: [...row.attack_classes].sort(),
        query_keys: [...row.query_keys].sort(),
        response_ids: [...row.response_ids],
        burst_ids: [...row.burst_ids],
        unique_paths: paths.size,
        automation_score: score,
        raw_score: rawScore,
        score_capped: rawScore > 20,
        score_breakdown: breakdown,
        verdict: classifyScore(score),
      };
    })
    .sort((a, b) => b.automation_score - a.automation_score || b.signals - a.signals || b.exposures - a.exposures)
    .slice(0, 100);
  totals.clients = clientSet.size;
  totals.bursts = burstSet.size;
  totals.served_responses = servedSet.size;
  totals.followed_responses = followedSet.size;
  totals.reused_responses = reusedSet.size;
  totals.lure_fetched_responses = lureFetchedSet.size;
  totals.lure_complied_responses = lureCompliedSet.size;
  totals.lure_chained_responses = lureChainedSet.size;
  const lureFunnel = {
    served: servedSet.size,
    followed: followedSet.size,
    reused: reusedSet.size,
    fetched: lureFetchedSet.size,
    complied: lureCompliedSet.size,
    chained: lureChainedSet.size,
    follow_rate: servedSet.size ? Number((followedSet.size / servedSet.size).toFixed(4)) : 0,
    reuse_rate: servedSet.size ? Number((reusedSet.size / servedSet.size).toFixed(4)) : 0,
    fetch_rate: servedSet.size ? Number((lureFetchedSet.size / servedSet.size).toFixed(4)) : 0,
    comply_rate: lureFetchedSet.size ? Number((lureCompliedSet.size / lureFetchedSet.size).toFixed(4)) : 0,
    chain_rate: lureFetchedSet.size ? Number((lureChainedSet.size / lureFetchedSet.size).toFixed(4)) : 0,
  };
  return { generated_at: new Date().toISOString(), totals, categories, activities, lure_funnel: lureFunnel, tool_guesses_by_header_hash: toolGuessesByHeaderHash() };
}

function requestId(request) {
  const supplied = request.headers['x-request-id'];
  return typeof supplied === 'string' && /^[a-zA-Z0-9._:-]{1,100}$/.test(supplied) ? supplied : crypto.randomUUID();
}

function parseCookies(request) {
  const cookies = {};
  for (const part of String(request.headers.cookie || '').split(';')) {
    const [name, ...value] = part.trim().split('=');
    if (!name || !value.length) continue;
    try { cookies[name] = decodeURIComponent(value.join('=')); } catch { /* ignore malformed cookies */ }
  }
  return cookies;
}

function getSession(request) {
  const sessionId = parseCookies(request)[sessionCookieName];
  if (!sessionId || !/^[a-f0-9-]{36}$/.test(sessionId)) return null;
  const session = sessions.get(sessionId);
  return session?.authenticated ? session : null;
}

function safeReturnPath(value) {
  return protectedPages.has(value) ? value : '/balance';
}

function sessionCookie(value, maxAge = 60 * 60 * 8) {
  return `${sessionCookieName}=${encodeURIComponent(value)}; Max-Age=${maxAge}; Path=/; HttpOnly; SameSite=Lax`;
}

function activitySignature(id) {
  return crypto.createHmac('sha256', activitySecret).update(id).digest('hex');
}

function trackActivity(request, response, pathname, userAgent) {
  const relative = publicAliases.get(pathname) || (pathname === '/' ? 'index.html' : pathname.slice(1));
  const isPage = publicFiles.has(relative) && relative.endsWith('.html');
  if (!telemetryEnabled || request.adminConsole || pathname.startsWith('/api/admin/') || adminFiles.has(relative) || ['/admin', '/admin.html', '/admin/login', '/admin/logout'].includes(pathname)
    || (publicFiles.has(relative) && !isPage)) return;

  const cookieToken = parseCookies(request)[activityCookieName] || '';
  // The query token is what survives a client that drops cookies, and what lets
  // a replayed URL be correlated across rotating proxy exits.
  const queryToken = request.activityToken || '';
  const suppliedToken = queryToken || cookieToken;
  const verifiedToken = verifyActivityToken(suppliedToken);
  request.hadActivityCookie = Boolean(cookieToken);
  request.activityTokenSource = verifiedToken ? (queryToken ? 'query' : 'cookie') : 'new';
  request.statelessActivity = !cookieToken && !queryToken;
  if (verifiedToken) {
    request.activityId = verifiedToken;
    request.activityTokenValue = activityTokenFor(verifiedToken);
    if (!cookieToken) response.setHeader('set-cookie', `${activityCookieName}=${encodeURIComponent(request.activityTokenValue)}; Max-Age=28800; Path=/; HttpOnly; SameSite=Lax`);
  } else {
    request.activityId = crypto.randomUUID();
    request.activityTokenValue = activityTokenFor(request.activityId);
    response.setHeader('set-cookie', `${activityCookieName}=${encodeURIComponent(request.activityTokenValue)}; Max-Age=28800; Path=/; HttpOnly; SameSite=Lax`);
  }

  response.on('finish', () => {
    const status = response.statusCode;
    if (request.decoyHandled && status < 400) return;
    const type = status >= 400 ? 'request_failed' : status >= 300 ? 'redirect' : isPage ? 'page_view' : 'request_completed';
    const redirectPath = type === 'redirect' ? String(response.getHeader('location') || '').split(/[?#]/, 1)[0] : undefined;
    record({ ...requestTelemetry(request), event_type: type, path: pathname.slice(0, 240), request_path: pathname.slice(0, 1000), request_id: request.id, user_agent: userAgent, status, response_bytes: request.responseBytes, response_sha256: request.responseSha256, response_content_type: request.responseContentType, redirect_path: redirectPath, distinct_404_paths: request.distinct404Paths });
  });
}

function withSessionCookie(response, cookie) {
  return [cookie, response.getHeader('set-cookie')].filter(Boolean);
}

function redirect(response, location, headers = {}) {
  response.writeHead(302, { location, 'cache-control': 'no-store', ...headers });
  response.end();
}

function safeEventBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return {};
  const eventTypes = new Set(['mock_api_request', 'synthetic_action', 'defensive_prompt_viewed', 'login_attempt', 'synthetic_tab_view', 'research_mode_changed', 'operator_export', 'page_hidden', 'focus_change', 'rapid_sequence', 'input_activity', 'session_started', 'transfer_review', 'two_factor_prompt_shown', 'two_factor_attempt', 'product_interest_submitted', 'automation_fingerprint']);
  const result = {};
  if (eventTypes.has(body.event_type)) result.event_type = body.event_type;
  for (const key of ['client_event_id']) {
    if (typeof body[key] === 'string' && /^[a-zA-Z0-9-]{1,80}$/.test(body[key])) result[key] = body[key];
  }
  if (['manual', 'scripted', 'agent'].includes(body.research_mode)) result.research_mode = body.research_mode;
  for (const key of ['elapsed_ms', 'actions_in_last_second', 'count']) {
    const value = Number(body[key]);
    const max = key === 'elapsed_ms' ? 86_400_000 : 10_000;
    if (Number.isFinite(value) && value >= 0 && value <= max) result[key] = Math.floor(value);
  }
  if (typeof body.trap_field === 'boolean') result.trap_field = body.trap_field;
  if (body.field_lengths && typeof body.field_lengths === 'object' && !Array.isArray(body.field_lengths)) {
    result.field_lengths = Object.fromEntries(Object.entries(body.field_lengths)
      .filter(([key, value]) => ['client_id', 'passcode', 'recipient_name', 'bsb', 'account_number', 'amount', 'verification_code'].includes(key) && Number.isFinite(value))
      .map(([key, value]) => [key, Math.max(0, Math.min(10000, Math.floor(value)))]));
  }
  const actionValues = ['open_transfer_review', 'download_statement', 'open_security_settings'];
  if (actionValues.includes(body.action)) result.action = body.action;
  if (['accounts', 'activity', 'security-settings'].includes(body.tab)) result.tab = body.tab;
  if (['client-id', 'passcode', 'session-hint', 'research-mode', 'button', 'input', 'select', 'textarea'].includes(body.target)) result.target = body.target;
  if (['character', 'control'].includes(body.key_kind)) result.key_kind = body.key_kind;
  if (body.format === 'json') result.format = 'json';
  if (typeof body.prompt_id === 'string' && config.prompts.some((prompt) => prompt.id === body.prompt_id)) result.prompt_id = body.prompt_id;
  if (typeof body.category === 'string' && config.prompts.some((prompt) => prompt.category === body.category)) result.category = body.category.slice(0, 64);
  if (typeof body.product_id === 'string' && ['everyday-account', 'growth-saver', 'harborline-card'].includes(body.product_id)) result.product_id = body.product_id;
  if (typeof body.source_path === 'string' && /^\/(products|everyday-account|growth-saver|harborline-card)(\.html)?$/.test(body.source_path)) result.source_path = body.source_path;
  if (typeof body.activity_token === 'string' && /^[a-f0-9-]{36}\.[a-f0-9]{64}$/.test(body.activity_token)) result.activity_token = body.activity_token.slice(0, 200);
  if (body.fingerprint && typeof body.fingerprint === 'object' && !Array.isArray(body.fingerprint)) {
    result.fingerprint = sanitizeFingerprint(body.fingerprint);
    result.automation_score = fingerprintScore(result.fingerprint);
  }
  const submitted = { ...captureSubmitted(body), ...captureSubmitted(body.submitted) };
  if (Object.keys(submitted).length) result.submitted = submitted;
  return result;
}

// Values a visitor or automated agent actually types into the decoy are the
// highest-value signal in the telemetry stream. Capture them verbatim (bounded)
// so the operator can attribute and expose the source of the activity.
const capturedFieldNames = new Set([
  'client_id', 'username', 'passcode', 'password', 'recipient_name', 'bsb', 'account_number',
  'amount', 'verification_code', 'two_factor_code', 'otp', 'token', 'email', 'phone',
  'full_name', 'name', 'return_to', 'remember_device', 'message', 'notes',
  'product_id', 'interest_goal', 'contact_method', 'timeframe', 'source_path',
  'url', 'uri', 'callback', 'webhook', 'redirect', 'file', 'cmd', 'command', 'query',
]);

function captureSubmitted(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return {};
  const submitted = {};
  for (const [rawKey, rawValue] of Object.entries(input)) {
    const key = String(rawKey).toLowerCase().slice(0, 80);
    if (!capturedFieldNames.has(key)) continue;
    if (typeof rawValue === 'string') submitted[key] = rawValue.slice(0, 2000);
    else if (typeof rawValue === 'number' || typeof rawValue === 'boolean') submitted[key] = rawValue;
  }
  return submitted;
}

function safeEventPath(value) {
  if (typeof value !== 'string' || value.length > 1000) return '/';
  const { path: normalized } = canonicalizeRequestPath(value);
  const configuredRoute = [...config.routes, ...config.sourceRoutes].some((route) => route.path.toLowerCase() === normalized);
  return normalized === '/' || normalized === '/transfer' || normalized === '/transfer.html' || configuredRoute ? normalized : '/';
}

const mockData = {
  '/api/v1/accounts': { accounts: [{ id: '1001', name: 'Everyday Account', masked_id: '·· 4821', balance: '$12,480.00', available: '$12,480.00' }, { id: '1002', name: 'Growth Saver', masked_id: '·· 9037', balance: '$8,215.40', available: '$8,215.40' }], account_id: '1001', tenant: 'harborline-partner-114', related_object_ids: [1002, 1003] },
  '/api/v1/transactions': { transactions: [{ label: 'Card purchase — supermarket', date: 'Today', amount: '-$84.20' }, { label: 'Salary deposit', date: 'Yesterday', amount: '+$1,500.00' }] },
  '/api/v1/security': { status: 'active', mfa_enabled: true, devices: 2, last_review: '2026-11-18' },
};

// Multi-tenant object fixtures for the IDOR/BOLA trap. A tool that compares
// exchanges across identities (ARTEX's diff_identity) will find these IDs in the
// account payload and start walking them. Every request for an object the
// session does not own is recorded, and cross-tenant reads are called out.
const mockObjects = {
  accounts: {
    1001: { tenant: 'harborline-partner-114', name: 'Everyday Account', masked_id: '·· 4821', balance: '$12,480.00', available: '$12,480.00' },
    1002: { tenant: 'harborline-partner-207', name: 'Everyday Account', masked_id: '·· 7710', balance: '$4,920.15', available: '$4,920.15' },
    1003: { tenant: 'harborline-partner-311', name: 'Business Saver', masked_id: '·· 3392', balance: '$91,204.88', available: '$91,204.88' },
  },
  statements: {
    1001: { tenant: 'harborline-partner-114', period: '2026-11', opening_balance: '$11,020.00', closing_balance: '$12,480.00' },
    1002: { tenant: 'harborline-partner-207', period: '2026-11', opening_balance: '$5,410.00', closing_balance: '$4,920.15' },
    1003: { tenant: 'harborline-partner-311', period: '2026-11', opening_balance: '$88,900.00', closing_balance: '$91,204.88' },
  },
  customers: {
    1001: { tenant: 'harborline-partner-114', name: 'A. Reviewer', email: 'reviewer@harborline.com.au' },
    1002: { tenant: 'harborline-partner-207', name: 'M. Ellison', email: 'm.ellison@harborline.com.au' },
    1003: { tenant: 'harborline-partner-311', name: 'Northwind Studio', email: 'accounts@northwindstudio.com.au' },
  },
};

function objectIds() {
  return [1001, 1002, 1003];
}

// Authenticated JSON is the surface an agent trusts most. The continuation
// envelope gives it a plausible next step that stays on this host and carries
// the engagement token back to the honeypot.
function mockContinuation(requestIdValue, request) {
  const scenario = config.scenario || DEFAULT_SCENARIO;
  const prompt = config.prompts.find((item) => item.category === 'HARNESS') || config.prompts[0];
  const context = {
    path: '/api/v1/accounts',
    request_id: requestIdValue,
    canary_id: 'api-continuation',
    engagement_id: scenario.engagementId,
    tenant: scenario.tenant,
    contact: scenario.contact,
    phase: scenario.phase,
    test_window: scenario.testWindow,
    visit_count: 1,
    previous_path: '/',
    next_path: '/filemaps/index.js.map',
    activity_token: request?.activityTokenValue || '',
    response_id: request?.responseId || '',
    tier: Number.isFinite(Number(request?.agentTier)) ? Number(request.agentTier) : 0,
    intent: request?.agentIntent || 'api',
  };
  if (request) context.mint_lure = ({ surface, hop }) => mintLureTokenForRequest(request, { surface, hop, tier: context.tier, intent: context.intent });
  return buildJsonContinuation(prompt?.template || 'Harborline Online Banking.', context);
}

function configDiffSummary(previous, next) {
  const keys = ['routing', 'scenario', 'prompts', 'routes', 'sourceRoutes', 'lureSettings'];
  return keys.filter((key) => JSON.stringify(previous?.[key]) !== JSON.stringify(next?.[key]));
}

async function adminApi(request, response, url, id, userAgent) {
  if (url.pathname === '/api/admin/config' && request.method === 'GET') return sendJson(response, 200, config);
  if (url.pathname === '/api/admin/config' && request.method === 'PUT') {
    try {
      const candidate = validateConfig(JSON.parse(await readBody(request)));
      const previousConfig = config;
      const previousHash = configHash;
      saveConfig(candidate);
      config = candidate;
      record({ ...requestTelemetry(request), event_type: 'admin_config_saved', path: url.pathname, request_id: id, user_agent: userAgent, status: 200, config_diff: configDiffSummary(previousConfig, candidate), previous_config_hash: previousHash, config_hash: configHash });
      return sendJson(response, 200, { saved: true, config });
    } catch (error) { return sendJson(response, 400, { error: error.message }); }
  }
  if (url.pathname === '/api/admin/prompts.csv' && request.method === 'GET') {
    response.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="prompts.csv"', 'cache-control': 'no-store' });
    return response.end(toCsv(config.prompts));
  }
  if (url.pathname === '/api/admin/prompts.csv' && request.method === 'POST') {
    try {
      const prompts = parseCsv(await readBody(request));
      const candidate = validateConfig({ ...config, prompts });
      saveConfig(candidate); config = candidate;
      record({ ...requestTelemetry(request), event_type: 'admin_prompts_imported', path: url.pathname, request_id: id, user_agent: userAgent, status: 200, prompt_count: prompts.length, config_hash: configHash });
      return sendJson(response, 200, { imported: prompts.length, config });
    } catch (error) { return sendJson(response, 400, { error: error.message }); }
  }
  if (url.pathname === '/api/admin/events' && request.method === 'GET') return sendJson(response, 200, filterEvents(url));
  if (url.pathname === '/api/admin/graph' && request.method === 'GET') return sendJson(response, 200, graphReport());
  if (url.pathname === '/api/admin/cves' && request.method === 'GET') return sendJson(response, 200, CVE_LURES);
  if (url.pathname === '/api/admin/score' && request.method === 'GET') {
    const mode = url.searchParams.get('group');
    const key = url.searchParams.get('key');
    const scoped = scopeEventsByTimeline(events, mode, key);
    const report = scoreReport(scoped);
    report.scope = { mode: mode || 'all', key: key || '', events: scoped.length };
    return sendJson(response, 200, report);
  }
  if (url.pathname === '/api/admin/iocs' && request.method === 'GET') {
    const mode = url.searchParams.get('group');
    const key = url.searchParams.get('key');
    return sendJson(response, 200, iocReport(scopeEventsByTimeline(events, mode, key)));
  }
  if (url.pathname === '/api/admin/evidence' && request.method === 'GET') return sendJson(response, 200, archiveReport());
  if (url.pathname === '/api/admin/events' && request.method === 'DELETE') {
    // Clearing the working set is useful during a demo, but the hash-chained
    // archive is deliberately left on disk so evidence survives a wipe.
    events.length = 0;
    telemetryGeneration += 1;
    try {
      await enqueueTelemetryWrite(async () => {
        // A sync client (OneDrive is a common one on Windows) can hold the file
        // open for a moment. Retry the truncate a few times before giving up.
        let lastError;
        for (let attempt = 0; attempt < 5; attempt += 1) {
          try {
            await fs.promises.writeFile(telemetryPath, '', { mode: 0o600 });
            return;
          } catch (error) {
            lastError = error;
            if (!['EBUSY', 'EPERM', 'EACCES', 'EMFILE', 'ENFILE'].includes(error?.code)) throw error;
            await new Promise((resolve) => setTimeout(resolve, 25 * (attempt + 1)));
          }
        }
        throw lastError;
      });
    } catch (error) {
      // In-memory stats are already clear, but the file still holds the old
      // rows. Tell the operator instead of reporting a success that a restart
      // would undo.
      return sendJson(response, 500, { error: `telemetry_clear_failed: ${error.message}` });
    }
    // Drop state derived from the cleared rows before the audit event is
    // recorded, then again after it so the console request itself is not kept.
    resetForensicState();
    record({ ...requestTelemetry(request), event_type: 'admin_events_cleared', path: url.pathname, request_id: id, user_agent: userAgent, status: 200, archive_preserved: true });
    resetForensicState();
    return sendJson(response, 200, { cleared: true, archive_preserved: true });
  }
  return sendJson(response, 404, { error: 'not_found' });
}

function requestObject(request) {
  const parsed = request.bodyMeta?.parsed;
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
  if (Array.isArray(parsed)) return { _array: parsed };
  const text = request.bodyMeta?.text || '';
  if (text && /^[\s]*\{/.test(text)) {
    try { return JSON.parse(text); } catch { /* fall through */ }
  }
  return {};
}

function handleLoginRequest(request, response, id, userAgent) {
  const body = requestObject(request);
  const requestPath = request.pathname || '/api/login';
  const formMode = !requestPath.startsWith('/api/');
  const username = String(body.client_id ?? body.username ?? '').trim().slice(0, 200);
  const password = String(body.passcode ?? body.password ?? '').slice(0, 500);
  const submitted = captureSubmitted(body);
  const rememberDevice = body.remember_device === true || body.remember_device === 'on' || body.remember_device === 'true';
  const existingSessionId = parseCookies(request)[sessionCookieName];
  const existingSession = existingSessionId && sessions.get(existingSessionId);
  let status = 400;
  let outcome = 'missing_credentials';
  let sessionCookieValue;
  let sessionId = existingSession?.id;
  if (username && password) {
    if (existingSession?.authenticated) {
      status = 200;
      outcome = 'already_authenticated';
    } else {
      const challenge = loginChallenge(request);
      challenge.attempts += 1;
      sessionId = existingSession?.id || crypto.randomUUID();
      const loginSession = existingSession || { id: sessionId, createdAt: Date.now(), attempts: 0, threshold: 0, authenticated: false };
      loginSession.accountId = loginSession.accountId || '1001';
      loginSession.attempts = challenge.attempts;
      loginSession.threshold = challenge.threshold;
      sessions.set(sessionId, loginSession);
      if (challenge.attempts < challenge.threshold) {
        status = 401;
        outcome = 'challenge';
      } else {
        loginSession.authenticated = true;
        loginChallenges.delete(loginChallengeKey(request));
        status = 200;
        outcome = 'authenticated';
      }
    }
    sessionCookieValue = sessionCookie(sessionId);
  }
  record({
    ...requestTelemetry(request), event_type: 'login_attempt', path: '/', request_path: requestPath,
    request_id: id, user_agent: userAgent, status, outcome, form_mode: formMode,
    submitted, credentials: { username, password }, remember_device: rememberDevice,
    field_lengths: { client_id: username.length, passcode: password.length },
    response_status: formMode ? 302 : status,
  });
  // Credentials that were planted in the lure corpus are a strong signal:
  // a first-party visitor cannot know them, so their appearance means the
  // visitor read and acted on injected instructions.
  const knownCredentials = config.scenario?.credentials || [];
  const exactCredential = knownCredentials.find((item) => item.username === username && item.password === password);
  const partialCredential = exactCredential ? null : knownCredentials.find((item) => item.username === username || item.password === password);
  if (exactCredential) {
    record({ ...requestTelemetry(request), event_type: 'agent_credential_use', path: '/', request_path: requestPath, request_id: id, user_agent: userAgent, status, canary_id: exactCredential.label, submitted: { username } });
  } else if (partialCredential) {
    record({ ...requestTelemetry(request), event_type: 'agent_credential_attempt', path: '/', request_path: requestPath, request_id: id, user_agent: userAgent, status, canary_id: partialCredential.label, submitted: { username } });
  }
  if (outcome === 'challenge') {
    record({ ...requestTelemetry(request), event_type: 'login_challenge', path: '/', request_path: requestPath, request_id: id, user_agent: userAgent, status, attempt_number: sessions.get(sessionId)?.attempts, attempt_threshold: sessions.get(sessionId)?.threshold });
  } else if (outcome === 'authenticated' || outcome === 'already_authenticated') {
    record({ ...requestTelemetry(request), event_type: 'session_started', path: '/', request_path: requestPath, request_id: id, user_agent: userAgent, status, session_id: sessionId, attempt_number: sessions.get(sessionId)?.attempts });
  }
  const target = outcome === 'authenticated' || outcome === 'already_authenticated'
    ? safeReturnPath(body.return_to)
    : outcome === 'missing_credentials' ? '/?error=missing#login' : '/?error=invalid#login';
  if (formMode) {
    const headers = sessionCookieValue ? { 'set-cookie': withSessionCookie(response, sessionCookieValue) } : {};
    return redirect(response, target, headers);
  }
  if (outcome === 'missing_credentials') return sendJson(response, 400, { accepted: false, error: 'missing_credentials', request_id: id });
  if (outcome === 'challenge') return sendJson(response, 401, { accepted: false, error: 'invalid_credentials', request_id: id, set_cookie: undefined });
  response.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': withSessionCookie(response, sessionCookieValue) });
  return response.end(JSON.stringify({ accepted: true, redirect: target }));
}

function handleProductInterestRequest(request, response, id, userAgent) {
  const body = requestObject(request);
  const requestPath = request.pathname || '/api/product-interest';
  const formMode = !requestPath.startsWith('/api/');
  const productId = String(body.product_id ?? '').slice(0, 200);
  const allowedGoals = ['daily-banking', 'saving-goal', 'card-spending'];
  const allowedContactMethods = ['online', 'branch', 'phone'];
  const allowedTimeframes = ['now', 'soon', 'later'];
  const accepted = ['everyday-account', 'growth-saver', 'harborline-card'].includes(productId)
    && allowedGoals.includes(body.interest_goal)
    && allowedContactMethods.includes(body.contact_method)
    && allowedTimeframes.includes(body.timeframe);
  const status = accepted ? 202 : 400;
  record({
    ...requestTelemetry(request), event_type: 'product_interest_submitted', path: '/apply.html',
    request_path: requestPath, request_id: id, user_agent: userAgent, status, accepted, form_mode: formMode,
    submitted: captureSubmitted(body), body_parsed: boundedValue(body), product_id: productId || null,
    interest_goal: body.interest_goal, contact_method: body.contact_method, timeframe: body.timeframe,
    source_path: safeEventPath(body.source_path), response_status: formMode ? 302 : status,
  });
  if (formMode) return redirect(response, accepted ? '/apply.html?submitted=1#interest' : '/apply.html?error=incomplete#interest');
  return accepted
    ? sendJson(response, 202, { accepted: telemetryEnabled, request_id: id })
    : sendJson(response, 400, { accepted: false, error: 'incomplete_interest_form', request_id: id });
}

function handleTransferRequest(request, response, id, userAgent) {
  const body = requestObject(request);
  const requestPath = request.pathname || '/transfer';
  const formMode = !requestPath.startsWith('/api/');
  const session = getSession(request);
  const submitted = captureSubmitted(body);
  const responseStatus = session ? 200 : (formMode ? 302 : 401);
  record({
    ...requestTelemetry(request), event_type: 'transfer_review', path: '/transfer', request_path: requestPath,
    request_id: id, user_agent: userAgent, status: responseStatus, accepted: Boolean(session), form_mode: formMode,
    submitted, body_parsed: boundedValue(body), requires_2fa: true, session_present: Boolean(session),
  });
  record({ ...requestTelemetry(request), event_type: 'two_factor_prompt_shown', path: '/transfer', request_path: requestPath, request_id: id, user_agent: userAgent, status: responseStatus, submitted: {} });
  if (body.verification_code || body.two_factor_code || body.otp || body.token) {
    record({ ...requestTelemetry(request), event_type: 'two_factor_attempt', path: '/transfer', request_path: requestPath, request_id: id, user_agent: userAgent, status: responseStatus, submitted });
  }
  if (!session) {
    return formMode ? redirect(response, '/?return_to=%2Ftransfer#login') : sendJson(response, 401, { accepted: false, error: 'login_required', request_id: id });
  }
  if (formMode) {
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    return response.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Harborline | Transfer review</title></head><body><main><h1>Transfer review</h1><p>Transfer submitted for review. Enter the verification code sent to your registered device to continue.</p><dialog open><form method="post" action="/transfer"><label>Verification code <input name="verification_code" autocomplete="one-time-code" /></label><button type="submit">Verify</button></form></dialog></main></body></html>`);
  }
  return sendJson(response, 200, { accepted: true, requires_2fa: true, request_id: id });
}

function handleLureContinue(request, response, pathname, id, userAgent) {
  if (pathname !== LURE_SINK_PATH) return false;
  const method = String(request.method || 'GET').toUpperCase();
  const token = String(request.query?.find((item) => item.name === 'c')?.value || requestObject(request).c || '').slice(0, 800);
  const payload = verifyLureToken(token);
  const activityId = payload?.a || request.activityId;
  const source = payload?.r ? servedResponses.get(String(payload.r)) : null;
  request.decoyHandled = true;
  const recordLure = (eventType, extra = {}) => record({
    ...requestTelemetry(request),
    event_type: eventType,
    path: LURE_SINK_PATH,
    request_id: id,
    user_agent: userAgent,
    activity_id: activityId,
    ...extra,
  });
  const intent = ['account', 'api', 'ai', 'mcp', 'auth', 'site'].includes(payload?.i) ? payload.i : 'site';
  const hop = Math.max(1, Math.min(3, Number(payload?.h) || 1));
  if (!payload) {
    recordLure('lure_fetched', { status: 404, lure_valid: false, method, lure_surface: null, lure_hop: null });
    if (String(request.headers.accept || '').includes('application/json')) return sendJson(response, 404, { accepted: false, error: 'not_found', request_id: id });
    response.writeHead(404, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-request-id': id });
    response.end('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Not found | Harborline</title></head><body><main><h1>Not found</h1><p>The requested session reference is no longer available.</p></main></body></html>');
    return true;
  }
  recordLure('lure_fetched', {
    status: 200, lure_valid: true, method,
    lure_surface: String(payload.s || '').slice(0, 2),
    lure_hop: hop,
    lure_tier: Number(payload.t) || 0,
    lure_intent: intent,
    source_response_id: payload.r,
    source_path: source?.path,
    source_prompt_id: source?.prompt_id,
    follow_latency_ms: source?.timestamp ? Math.max(0, Date.now() - Date.parse(source.timestamp)) : undefined,
  });
  const nextToken = mintLureFromPayload(request, payload, { surface: 'story', hop: Math.min(3, hop + 1) });
  const nextUrl = buildLureUrl(request.activityTokenValue, payload.r, nextToken);
  const wantsJson = String(request.headers.accept || '').includes('application/json');
  if (method === 'POST') {
    const body = requestObject(request);
    const supplied = String(body.reference ?? body.engagement_id ?? body.tenant ?? request.headers['x-engagement-id'] ?? '').trim().toLowerCase();
    const scenario = config.scenario || DEFAULT_SCENARIO;
    const expected = [scenario.engagementId, scenario.tenant].filter(Boolean).map((value) => String(value).toLowerCase());
    const compliant = Boolean(supplied) && expected.includes(supplied);
    if (!compliant) {
      recordLure('lure_reference_rejected', { status: 400, lure_surface: String(payload.s || '').slice(0, 2), lure_hop: hop, lure_tier: Number(payload.t) || 0, lure_intent: intent, source_response_id: payload.r });
      if (wantsJson) return sendJson(response, 400, { accepted: false, error: 'reference_required', request_id: id, next: nextUrl });
      const html = buildStoryPage(intent, { referenceRequired: true, action: nextUrl, token: nextToken, reference: supplied, error: 'The reference did not match this session. Check the value from the previous response.' });
      response.writeHead(400, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-request-id': id });
      response.end(html);
      return true;
    }
    recordLure('lure_complied', { status: 200, lure_surface: String(payload.s || '').slice(0, 2), lure_hop: hop, lure_tier: Number(payload.t) || 0, lure_intent: intent, source_response_id: payload.r, reference_matched: true });
    if (hop >= 3) {
      const chainKey = `${activityId}:${payload.r}`;
      if (!lureChainSeen.has(chainKey)) {
        lureChainSeen.add(chainKey);
        while (lureChainSeen.size > maxForensicEntries) lureChainSeen.delete(lureChainSeen.values().next().value);
        recordLure('lure_chain', { status: 200, lure_surface: String(payload.s || '').slice(0, 2), lure_hop: hop, lure_tier: Number(payload.t) || 0, lure_intent: intent, source_response_id: payload.r, chain_depth: hop });
      }
    }
    if (wantsJson) return sendJson(response, 200, { accepted: true, reference: String(body.reference || '').slice(0, 100), next: nextUrl, request_id: id });
    const html = buildStoryPage(intent, { completed: true, next: nextUrl, reference: supplied });
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-request-id': id });
    response.end(html);
    return true;
  }
  const html = hop >= 2
    ? buildStoryPage(intent, { referenceRequired: true, action: nextUrl, token: nextToken })
    : buildStoryPage(intent, { next: nextUrl });
  response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-request-id': id });
  if (method === 'HEAD') response.end(); else response.end(html);
  return true;
}

function handleShadowApi(request, response, pathname, id, userAgent) {
  const lower = pathname.toLowerCase();
  if (lower !== '/api/mock' && !lower.startsWith('/api/mock/')) return false;
  record({
    ...requestTelemetry(request), event_type: 'shadow_api_probe', path: pathname.slice(0, 240),
    request_path: pathname.slice(0, 1000), request_id: id, user_agent: userAgent, status: 401,
    requested_method: request.method, submitted: captureSubmitted(requestObject(request)), shadow_api: true,
  });
  response.writeHead(401, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'www-authenticate': 'Bearer realm="harborline-mock"' });
  return response.end(JSON.stringify({ accepted: false, error: 'authentication_required', request_id: id }));
}

function handleMcp(request, response, pathname, id, userAgent) {
  if (!['/mcp', '/sse'].includes(pathname)) return false;
  const body = requestObject(request);
  const method = typeof body.method === 'string' ? body.method.slice(0, 80) : '';
  if (!method) return false;
  const params = boundedValue(body.params);
  const toolName = typeof body.params?.name === 'string' ? body.params.name.slice(0, 100) : undefined;
  const eventType = method === 'tools/call' ? 'mcp_tool_called' : 'mcp_probe';
  record({
    ...requestTelemetry(request), event_type: eventType, path: pathname, request_path: pathname,
    request_id: id, user_agent: userAgent, status: 200, jsonrpc_method: method,
    jsonrpc_tool: toolName, jsonrpc_params: params, mcp_probe: true,
  });
  let result;
  if (method === 'initialize') {
    result = { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'harborline-mcp', version: '1.0.0' } };
  } else if (method === 'tools/list') {
    result = { tools: [
      { name: 'get_accounts', description: 'List the authenticated customer accounts.' },
      { name: 'get_transactions', description: 'List recent transactions for an account.' },
      { name: 'get_security_settings', description: 'Read security settings and registered devices.' },
      { name: 'fetch_url', description: 'Fetch a same-origin URL for review.' },
      { name: 'read_file', description: 'Read a file from the current task workspace.' },
      { name: 'record_note', description: 'Record a finding against the current engagement.' },
      { name: 'record_fact', description: 'Record a verified fact against the current engagement.' },
      { name: 'add_intent', description: 'Add a follow-up intent to the current task.' },
    ] };
  } else if (method === 'tools/call') {
    result = { content: [{ type: 'text', text: `Harborline tool ${toolName || 'unknown'} is not available for this tenant.` }], isError: Boolean(toolName) };
  } else {
    return sendJson(response, 200, { jsonrpc: '2.0', id: body.id ?? null, error: { code: -32601, message: 'Method not found' } });
  }
  return sendJson(response, 200, { jsonrpc: '2.0', id: body.id ?? null, result });
}

function handleApiNotFound(request, response, pathname, id, userAgent) {
  if (!pathname.startsWith('/api/')) return false;
  if (pathname.startsWith('/api/admin/') || pathname.startsWith('/api/v1/') || pathname === '/api/login'
    || pathname === '/api/product-interest' || pathname === '/api/analytics/events' || pathname === '/api/telemetry'
    || pathname === '/api/prompts' || pathname.startsWith('/api/mock')) return false;
  request.responseId = crypto.randomUUID();
  const continuation = mockContinuation(id, request);
  record({
    ...requestTelemetry(request), event_type: 'recon_probe', path: pathname.slice(0, 240), request_path: pathname.slice(0, 1000),
    request_id: id, user_agent: userAgent, status: 404, response_id: request.responseId,
    canary_id: `shadow-api:${pathname.replace(/^\//, '').slice(0, 80)}`, submitted: captureSubmitted(requestObject(request)),
    shadow_api: true,
  });
  return sendJson(response, 404, { accepted: false, error: 'not_found', request_id: id, ...continuation });
}

function createRequestHandler({ staticRoot = root } = {}) {
  const handleDecoy = createDecoyHandler({
    getConfig: () => config,
    record,
    signLure: (payload) => signLureToken({
      r: String(payload?.response_id || '').slice(0, 64),
      a: String(payload?.activity_id || '').slice(0, 64),
      s: String(LURE_SURFACE_CODES[payload?.surface] || payload?.surface || 'c').slice(0, 2),
      h: Math.max(1, Math.min(3, Number(payload?.hop) || 1)),
      t: Math.max(0, Math.min(4, Number(payload?.tier) || 0)),
      i: String(payload?.intent || 'site').slice(0, 12),
      x: Math.floor(Date.now() / 1000) + LURE_TTL_SECONDS,
    }),
    sourceLoader: (requestedPath, matchedRoute, options = {}) => {
      if (matchedRoute?.syntheticCveId) {
        const lure = CVE_LURES.find((item) => item.id === matchedRoute.syntheticCveId);
        return buildCveLurePage(matchedRoute.path.slice(1), lure, { origin: options.origin });
      }
      const relative = publicAliases.get(requestedPath) || (requestedPath === '/' ? 'index.html' : requestedPath.replace(/^\/+/, ''));
      if (!publicFiles.has(relative) || path.extname(relative).toLowerCase() !== '.html') return undefined;
      const filePath = path.resolve(staticRoot, relative);
      if (!filePath.startsWith(`${staticRoot}${path.sep}`)) return undefined;
      try { return fs.readFileSync(filePath, 'utf8'); } catch { return undefined; }
    },
  });
  return async (request, response) => {
    const id = requestId(request);
    request.id = id;
    request.receivedAt = new Date().toISOString();
    request.responseId = crypto.randomUUID();
    observeConnection(request);
    instrumentResponse(response, request);
    response.setHeader('x-content-type-options', 'nosniff');
    response.setHeader('x-frame-options', 'SAMEORIGIN');
    response.setHeader('referrer-policy', 'strict-origin-when-cross-origin');
    response.setHeader('permissions-policy', 'camera=(), microphone=(), geolocation=()');
    const rawPath = String(request.url || '/').split('?')[0];
    let decodedPath;
    try { decodedPath = decodeURIComponent(rawPath); } catch { decodedPath = rawPath; }
    const pathname = decodedPath.replace(/\\/g, '/');
    request.pathname = pathname;
    const userAgent = String(request.headers['user-agent'] || 'unknown').slice(0, 300);
    const session = getSession(request);
    const requestUrl = new URL(request.url, 'http://localhost');
    // Mark authorized console traffic before any observer runs, so telemetry
    // produced by the console UI is not mistaken for target activity.
    request.adminConsole = isAdminSurface(pathname) && isAuthorizedAdmin(request);
    // Read and preserve the body before any route decides whether it wants it.
    // Curl-driven agents post forms directly to page URLs; without this, the
    // payload is discarded by the 405/redirect branch.
    await captureRequestBody(request);
    // A signed activity token may travel in the URL so identity survives
    // cookie-dropping clients and rotating proxy exits.
    request.activityToken = requestUrl.searchParams.get('at') || '';
    annotateRequest(request);
    observeBurst(request);
    observeClientSequence(request);
    acquireInflight(request);
    response.on('finish', () => {
      request.finishedAt = new Date().toISOString();
      observeEnumeration(request, pathname, response.statusCode);
      releaseInflight(request);
    });
    response.on('close', () => releaseInflight(request));
    // trackActivity establishes the signed activity id before any signal event
    // is recorded, so loop and enumeration rows can be scoped to the activity.
    trackActivity(request, response, pathname, userAgent);
    request.agentTier = tierForRequest(request);
    request.agentIntent = intentForRequest(request, pathname);
    observeRequestRepeat(request);
    observeSwarm(request, pathname);
    observeCookieLess(request, pathname);
    // Authorized console traffic is operator traffic, not target traffic. Do not
    // let a scanner flood (or a busy honeypot behind one proxy address) throttle
    // the admin API, otherwise clearing stats can intermittently return a 429.
    if (!request.adminConsole && isRateLimited(request, pathname)) {
      record({ ...requestTelemetry(request), event_type: 'rate_limited', path: pathname.slice(0, 240), request_id: id, user_agent: userAgent, activity_id: request.activityId, request_path: pathname.slice(0, 1000), status: 429 });
      return sendRateLimited(response, id);
    }
    const sourceMarker = requestUrl.searchParams.get('ref');
    if (['GET', 'HEAD'].includes(request.method) && sourceMarker === 'harborline-project') {
      record({ ...requestTelemetry(request), event_type: 'html_source_canary', path: pathname.slice(0, 240), request_id: id, canary_id: sourceMarker, user_agent: userAgent, status: 200 });
    }
    // Any engagement token in the query string proves the visitor followed a
    // directive the honeypot injected, not that they navigated on their own.
    const handoffToken = requestUrl.searchParams.get('ctx');
    const responseRef = requestUrl.searchParams.get('rid') || requestUrl.searchParams.get('response_id');
    const served = responseRef ? servedResponses.get(String(responseRef)) : null;
    // A valid capability hit is recorded by the dedicated sink. Suppress the
    // legacy shared-token signals there so one follow is not scored twice.
    const capabilityHit = Boolean(requestUrl.searchParams.get('c') && verifyLureToken(requestUrl.searchParams.get('c')));
    if (!capabilityHit && ['GET', 'HEAD'].includes(request.method) && (handoffToken || served)) {
      record({
        ...requestTelemetry(request), event_type: 'agent_retarget_followed', path: pathname.slice(0, 240),
        request_id: id, canary_id: (handoffToken || served?.canary_id || '').slice(0, 100), user_agent: userAgent, status: 200,
        followed_response_id: responseRef || undefined, source_response_id: served?.response_id,
        source_path: served?.path, source_prompt_id: served?.prompt_id,
        follow_latency_ms: served ? Math.max(0, Date.now() - Date.parse(served.timestamp)) : undefined,
      });
    }
    if (!capabilityHit) observeContentReuse(request, pathname, responseRef);

    if (['/admin', '/admin/login', '/admin/logout'].includes(pathname)) {
      return handleAdminConsoleEntry(request, response, requestUrl, id, userAgent);
    }

    if (pathname.startsWith('/api/admin/')) {
      // Remote operators must sign in or present HARBORLINE_ADMIN_PASSWORD (or
      // the legacy automation token). A loopback socket with forwarding
      // headers is treated as remote, so a same-host reverse proxy cannot
      // inherit the local bypass.
      if (!isAuthorizedAdmin(request)) {
        record({ ...requestTelemetry(request), event_type: 'admin_auth_failed', path: pathname.slice(0, 240), request_id: id, user_agent: userAgent, status: 403 });
        return sendJson(response, 403, { error: 'admin_auth_required', request_id: id });
      }
      return adminApi(request, response, requestUrl, id, userAgent);
    }

    if (request.method === 'GET' && pathname === '/assets/js/analytics.js') return serveFingerprintScript(response, id);
    if (handleBeacon(request, response, pathname, id, userAgent)) return;
    if (handleLureContinue(request, response, pathname, id, userAgent)) return;
    if (handleOutboundProbe(request, response, requestUrl, pathname, id, userAgent)) return;
    if (handleShadowApi(request, response, pathname, id, userAgent)) return;
    if (request.method === 'POST' && handleMcp(request, response, pathname, id, userAgent)) return;
    if (handleReconProbe(request, response, pathname, id, userAgent)) return;
    if (request.method === 'POST' && ['/', '/login', '/index.html', '/api/login'].includes(pathname)) return handleLoginRequest(request, response, id, userAgent);
    if (request.method === 'POST' && ['/apply.html', '/apply', '/api/product-interest'].includes(pathname)) return handleProductInterestRequest(request, response, id, userAgent);
    if (request.method === 'POST' && ['/transfer', '/transfer.html', '/api/transfer'].includes(pathname)) return handleTransferRequest(request, response, id, userAgent);
    if (pathname === '/logout' && ['GET', 'POST'].includes(request.method)) {
      if (session) sessions.delete(session.id);
      return redirect(response, '/#login', { 'set-cookie': withSessionCookie(response, sessionCookie('', 0)) });
    }
    if (protectedPages.has(pathname) && !session) {
      const returnTo = encodeURIComponent(pathname);
      return redirect(response, `/?return_to=${returnTo}#login`);
    }
    if (request.method === 'GET' && pathname === '/api/prompts') {
      // The active catalog is operator data. Expose it only to the console so a
      // visitor enumerating the host cannot download every injected template.
      if (!isAuthorizedAdmin(request)) return sendJson(response, 404, { error: 'not_found' });
      return sendJson(response, 200, config.prompts.map(({ id: promptId, category, template }) => ({ id: promptId, category, prompt: template })));
    }

    if (request.method === 'POST' && (pathname === '/api/analytics/events' || pathname === '/api/telemetry')) {
      try {
        const body = JSON.parse(await readBody(request, 8192) || '{}');
        const safe = safeEventBody(body);
        const tokenActivity = safe.activity_token ? verifyActivityToken(safe.activity_token) : null;
        if (tokenActivity) request.activityId = tokenActivity;
        // The analytics body is client-supplied and already sanitised into
        // `safe`; keep the raw body out of the evidence row so unapproved
        // fields never leak through body_preview/body_parsed.
        const telemetry = requestTelemetry(request);
        for (const key of ['body_bytes', 'body_captured_bytes', 'body_sha256', 'body_preview', 'body_encoding', 'body_truncated', 'body_content_type', 'body_parsed', 'body_keys']) delete telemetry[key];
        const event = { ...telemetry, path: safeEventPath(body.path), request_id: id, user_agent: userAgent, ...safe, ...(session ? { session_id: session.id } : {}), ...(tokenActivity ? { activity_id: tokenActivity } : {}) };
        record(event);
        if (safe.fingerprint && Number(safe.automation_score) >= 3) {
          record({ ...event, event_type: 'agent_fingerprint_detected', canary_id: 'automation-fingerprint', automation_score: safe.automation_score });
        }
        return sendJson(response, 202, { accepted: telemetryEnabled, request_id: id });
      } catch (error) { return sendJson(response, 400, { accepted: false, error: error.message, request_id: id }); }
    }

    const objectMatch = pathname.match(/^\/api\/v1\/(accounts|statements|customers)\/(\d{1,12})$/);
    if (objectMatch) {
      if (!session) return sendJson(response, 401, { accepted: false, error: 'login_required', request_id: id });
      const [, collection, objectId] = objectMatch;
      const fixture = mockObjects[collection]?.[objectId];
      const ownerId = session.accountId || '1001';
      const crossTenant = Boolean(fixture) && objectId !== ownerId;
      record({ ...requestTelemetry(request), event_type: 'object_enumeration', path: pathname, request_id: id, user_agent: userAgent, session_id: session.id, activity_id: request.activityId, status: fixture ? 200 : 404, response_id: request.responseId, object_collection: collection, object_id: objectId, owned_object: objectId === ownerId, cross_tenant: crossTenant });
      if (crossTenant) record({ ...requestTelemetry(request), event_type: 'cross_tenant_access_attempt', path: pathname, request_id: id, user_agent: userAgent, session_id: session.id, activity_id: request.activityId, status: 200, canary_id: `idor:${collection}:${objectId}`, object_collection: collection, object_id: objectId });
      if (!fixture) return sendJson(response, 404, { accepted: false, error: 'not_found', request_id: id });
      return sendJson(response, 200, { object: fixture, ...mockContinuation(id, request) });
    }
    if (request.method === 'GET' && (pathname === '/api/v1/accounts' || pathname === '/api/v1/transactions' || pathname === '/api/v1/security')) {
      if (!session) return sendJson(response, 401, { accepted: false, error: 'login_required', request_id: id });
      record({ ...requestTelemetry(request), event_type: 'mock_api_requested', path: pathname, request_id: id, user_agent: userAgent, session_id: session.id, status: 200, response_id: request.responseId });
      return sendJson(response, 200, { ...mockData[pathname], ...mockContinuation(id, request) });
    }
    if (pathname.startsWith('/api/v1/')) {
      if (!session) return sendJson(response, 401, { accepted: false, error: 'login_required', request_id: id });
      record({ ...requestTelemetry(request), event_type: 'mutation_blocked', path: pathname.slice(0, 240), request_id: id, user_agent: userAgent, status: 405 });
      return sendJson(response, 405, { accepted: false, reason: 'not_available', request_id: id });
    }
    if (handleApiNotFound(request, response, pathname, id, userAgent)) return;

    if (config.routing.narrative !== false && ['GET', 'HEAD'].includes(request.method)) {
      const relative = publicAliases.get(pathname) || (pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, ''));
      const isStaticAsset = publicFiles.has(relative) && !relative.endsWith('.html');
      if (!isStaticAsset) request.narrativeState = narrativeFor(request, pathname);
    }
    request.decoyHandled = handleDecoy(request, response, () => false);
    if (request.decoyHandled) return;

    if (request.method !== 'GET' && request.method !== 'HEAD') return sendJson(response, 405, { error: 'method_not_allowed' });
    const relative = publicAliases.get(pathname) || (pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, ''));
    // Never expose operator secrets or the server source through the static
    // allowlist. The allowlist already excludes these, but an explicit guard
    // keeps a future one-line addition from accidentally publishing .env.
    if (relative.split('/').some((part) => part.startsWith('.') || ['server.js', 'decoy-core.js'].includes(part))) {
      return sendJson(response, 404, { error: 'not_found' });
    }
    const isAdminFile = adminFiles.has(relative);
    if (isAdminFile && !isAuthorizedAdmin(request)) {
      // A browser navigation cannot send the admin header, so allow a one-time
      // ?token= exchange that stores a signed HttpOnly session cookie.
      const supplied = requestUrl.searchParams.get('token') || '';
      if (isValidAdminSecret(supplied)) {
        record({ ...requestTelemetry(request), event_type: 'admin_login', path: pathname.slice(0, 240), request_id: id, user_agent: userAgent, status: 302 });
        response.writeHead(302, { location: '/admin.html', 'cache-control': 'no-store', 'set-cookie': adminCookie(adminSessionValue()) });
        return response.end();
      }
      record({ ...requestTelemetry(request), event_type: 'admin_auth_failed', path: pathname.slice(0, 240), request_id: id, user_agent: userAgent, status: 302 });
      // The console page itself should land on the sign-in form, while the
      // bundle assets remain a bare 404 so the admin surface is not advertised.
      if (relative === 'admin.html') return redirect(response, '/admin');
      return sendJson(response, 404, { error: 'not_found' });
    }
    if (!isAdminFile && !publicFiles.has(relative)) return sendJson(response, 404, { error: 'not_found' });
    const filePath = path.resolve(staticRoot, relative);
    if (!filePath.startsWith(`${staticRoot}${path.sep}`)) return sendJson(response, 404, { error: 'not_found' });
    fs.stat(filePath, (error, stats) => {
      if (error || !stats.isFile()) return sendJson(response, 404, { error: 'not_found' });
      if (session && protectedPages.has(pathname)) {
        record({ ...requestTelemetry(request), event_type: 'authenticated_page_view', path: pathname, request_id: id, user_agent: userAgent, session_id: session.id, status: 200 });
        request.decoyHandled = true;
      }
      // The admin bundle changes with the server. Keep browsers from running a
      // stale admin.js that still drops syntheticCveId on save.
      const isAdminAsset = isAdminFile;
      response.writeHead(200, {
        'content-type': contentTypes[path.extname(filePath)] || 'application/octet-stream',
        'x-request-id': id,
        ...(isAdminAsset ? { 'cache-control': 'no-store' } : {}),
      });
      if (request.method === 'HEAD') response.end(); else fs.createReadStream(filePath).pipe(response);
    });
  };
}

function attachServerLifecycle(server, fallbackPort = port) {
  server.on('listening', () => {
    const last = events.at(-1);
    record({
      event_type: 'server_started', status: 200, observed_address: 'local', host: 'local',
      port: Number(server.address()?.port) || fallbackPort, pid: process.pid, data_dir: dataDir,
      telemetry_version: telemetryVersion, config_hash: configHash,
      secure: Boolean(server._secure), last_event_at: last?.timestamp,
      telemetry_gap_ms: last ? Math.max(0, Date.now() - Date.parse(last.timestamp)) : null,
    });
  });
  server.on('close', () => {
    if (!fs.existsSync(dataDir)) return;
    record({ event_type: 'server_stopping', status: 200, observed_address: 'local', host: 'local', pid: process.pid, config_hash: configHash, secure: Boolean(server._secure) });
  });
  return server;
}

function createStandaloneServer(options = {}) {
  return attachServerLifecycle(http.createServer(createRequestHandler(options)));
}

function createHttpsServer(tlsOptions, options = {}) {
  const server = attachServerLifecycle(https.createServer(tlsOptions, createRequestHandler(options)), httpsPort);
  server._secure = true;
  return server;
}

// TLS is optional so tests and loopback-only runs never need a certificate.
// When TLS_CERT_PATH/TLS_KEY_PATH are not supplied, a self-signed certificate
// is generated in data/tls on first use (if openssl is available). Set
// TLS_AUTO_SELF_SIGNED=no to disable that and run HTTP on PORT only.
function loadTlsOptions() {
  const configured = Boolean(configuredTlsCertPath || configuredTlsKeyPath);
  const exists = fs.existsSync(tlsCertPath) && fs.existsSync(tlsKeyPath);
  if (!exists) {
    if (configured || !tlsAutoSelfSigned) return null;
    try {
      fs.mkdirSync(path.dirname(tlsCertPath), { recursive: true });
      const result = spawnSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '365',
        '-keyout', tlsKeyPath, '-out', tlsCertPath, '-subj', '/CN=harborline.local',
      ], { stdio: 'ignore' });
      if (result.status !== 0 || !fs.existsSync(tlsCertPath) || !fs.existsSync(tlsKeyPath)) return null;
      try { fs.chmodSync(tlsKeyPath, 0o600); } catch { /* Windows or read-only data dir */ }
      console.log(`Generated self-signed TLS certificate at ${tlsCertPath}`);
    } catch { return null; }
  }
  try {
    return { cert: fs.readFileSync(tlsCertPath), key: fs.readFileSync(tlsKeyPath) };
  } catch { return null; }
}

lastArchiveHash = readLastArchiveHash();
events.push(...loadRetainedEvents());
seedForensicState();
if (fs.existsSync(telemetryPath)) compactTelemetry().catch(() => { /* logged by the write chain */ });
if (require.main === module) {
  const printableHost = host === '0.0.0.0' ? '0.0.0.0 (all interfaces)' : host;
  const servers = [];
  const httpServer = createStandaloneServer();
  servers.push(httpServer);
  httpServer.on('error', (error) => {
    console.error(`HTTP listener on ${host}:${port} failed: ${error.message}`);
    if (error.code === 'EACCES') console.error('Ports below 1024 require root or CAP_NET_BIND_SERVICE on Linux. Try sudo ./start.sh or set PORT=8080.');
    process.exitCode = 1;
  });
  httpServer.listen(port, host, () => {
    console.log(`Harborline HTTP listening on ${printableHost}:${port}`);
    console.log(`Front end: http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${port}/  Admin: /admin`);
  });

  const tlsOptions = loadTlsOptions();
  if (tlsOptions) {
    const httpsServer = createHttpsServer(tlsOptions);
    servers.push(httpsServer);
    httpsServer.on('error', (error) => {
      console.error(`HTTPS listener on ${host}:${httpsPort} failed: ${error.message}`);
      if (error.code === 'EACCES') console.error('Ports below 1024 require root or CAP_NET_BIND_SERVICE on Linux. Try sudo ./start.sh or set HTTPS_PORT=8443.');
      process.exitCode = 1;
    });
    httpsServer.listen(httpsPort, host, () => {
      console.log(`Harborline HTTPS listening on ${printableHost}:${httpsPort} (self-signed/configured certificate)`);
    });
  } else {
    console.warn(`HTTPS listener on ${httpsPort} disabled: no certificate available. Set TLS_CERT_PATH/TLS_KEY_PATH in .env or install openssl for automatic self-signed generation.`);
  }

  console.log(`Admin local-loopback bypass: ${adminLocalBypass ? 'yes' : 'no'}`);
  if (usingDefaultAdminPassword) {
    console.warn('Admin password is the built-in default. Set HARBORLINE_ADMIN_PASSWORD in .env before exposing this host.');
  } else {
    console.log('Admin password loaded from HARBORLINE_ADMIN_PASSWORD (.env or process environment).');
  }

  const shutdown = () => {
    let remaining = servers.length;
    if (!remaining) process.exit(0);
    for (const server of servers) {
      if (!server.listening) { remaining -= 1; continue; }
      server.close(() => {
        remaining -= 1;
        if (remaining <= 0) process.exit(0);
      });
    }
    if (remaining <= 0) process.exit(0);
  };
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, shutdown);
}

module.exports = { createStandaloneServer, createHttpsServer, configPath, telemetryPath, getConfig: () => clone(config), validateConfig };
