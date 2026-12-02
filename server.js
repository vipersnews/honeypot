const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { CVE_LURES, DEFAULT_CONFIG, DEFAULT_SCENARIO, buildCveLurePage, buildHtmlBodyInjection, buildJsonContinuation, canonicalizeRequestPath, createDecoyHandler, escapeText, injectHtmlBody, isLoopbackAddress, renderTemplate, requestTelemetry } = require('./decoy-core');
const { normalizeProjectOrigin } = require('./source-lure');

const root = __dirname;
const port = Number(process.env.PORT || 4173);
// HARBORLINE_DATA_DIR lets a test process use its own config and telemetry
// files, so parallel test files never rewrite each other's event log.
const dataDir = process.env.HARBORLINE_DATA_DIR ? path.resolve(process.env.HARBORLINE_DATA_DIR) : path.join(root, 'data');
const configPath = path.join(dataDir, 'config.json');
const telemetryPath = path.join(dataDir, 'events.jsonl');
// The archive is append-only and hash-chained. Clearing the working telemetry
// never removes it, so a successful operator compromise cannot erase history.
const archivePath = path.join(dataDir, 'events.archive.jsonl');
const retentionMs = Math.max(60_000, Number(process.env.TELEMETRY_RETENTION_HOURS || 24) * 60 * 60 * 1000);
const telemetryEnabled = process.env.TELEMETRY_RECORDING !== 'off';
const maxEvents = 5000;
const events = [];
const rateBuckets = new Map();
const sessions = new Map();
const narrativeStates = new Map();
const narrativeStateLimit = 5000;
const activityObservations = new Map();
const cookieLessBuckets = new Map();
const alertThrottle = new Map();
// A generated token is printed once at startup. Set HARBORLINE_ADMIN_TOKEN to
// pin it (and keep it out of shell history / process listings where possible).
const adminToken = process.env.HARBORLINE_ADMIN_TOKEN || crypto.randomBytes(24).toString('hex');
const alertWebhook = process.env.HARBORLINE_ALERT_WEBHOOK || '';
const signalEventTypes = new Set([
  'agent_credential_use', 'agent_credential_attempt', 'agent_retarget_followed', 'agent_loop_detected', 'html_source_canary',
  'agent_beacon_fetched', 'agent_swarm_detected', 'agent_fingerprint_detected', 'oob_probe', 'oast_token_seen',
  'object_enumeration', 'cross_tenant_access_attempt', 'mcp_probe', 'cookie_less_crawl',
]);
const sessionCookieName = 'harborline_session';
const activityCookieName = 'harborline_activity';
const activitySecret = crypto.randomBytes(32);
let lastArchiveHash = '';
let telemetryGeneration = 0;
let telemetryWriteChain = Promise.resolve();
const renderBeaconGif = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
const protectedPages = new Set(['/balance', '/balance.html', '/transfer', '/transfer.html']);
const publicFiles = new Set(['index.html', 'styles.css', 'app.js', 'balance.html', 'contact.html', 'branches.html', 'products.html', 'everyday-account.html', 'growth-saver.html', 'harborline-card.html', 'apply.html', 'apply.js', 'apply-page.css', 'transfer.html', 'transfer.js', 'admin.html', 'admin.js', 'admin.css', 'admin-lure.css', 'source-lure.js', 'robots.txt', 'manifest.json', 'prompts.csv']);
const publicAliases = new Map([['/balance', 'balance.html'], ['/contact', 'contact.html'], ['/contact-us', 'contact.html'], ['/branches', 'branches.html'], ['/products', 'products.html'], ['/apply', 'apply.html'], ['/transfer', 'transfer.html']]);
// The admin console is a control-plane asset and stays outside the decoy route
// inventory so its loopback-only guard cannot be bypassed by source injection.
const htmlPagePaths = [...publicFiles].filter((file) => file.endsWith('.html') && file !== 'admin.html').map((file) => `/${file}`);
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
  try { return validateConfig(JSON.parse(fs.readFileSync(configPath, 'utf8'))); }
  catch (error) {
    if (fs.existsSync(configPath)) console.warn(`Invalid runtime config; using defaults: ${error.message}`);
    const initial = validateConfig(DEFAULT_CONFIG);
    saveConfig(initial);
    return initial;
  }
}

function saveConfig(config) {
  fs.mkdirSync(dataDir, { recursive: true });
  const temporary = `${configPath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(temporary, configPath);
}

let config = loadConfig();

function loadRetainedEvents() {
  try {
    const cutoff = Date.now() - retentionMs;
    return fs.readFileSync(telemetryPath, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)).filter((event) => Date.parse(event.timestamp) >= cutoff).slice(-maxEvents);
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
function enqueueTelemetryWrite(task) {
  telemetryWriteChain = telemetryWriteChain.then(task).catch((error) => console.warn(`Telemetry write failed: ${error.message}`));
  return telemetryWriteChain;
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

function record(event) {
  if (!telemetryEnabled) return;
  const normalized = { schema_version: 1, timestamp: new Date().toISOString(), ...event };
  const cutoff = Date.now() - retentionMs;
  events.push(normalized);
  while (events.length > maxEvents || Date.parse(events[0].timestamp) < cutoff) events.shift();
  fs.mkdirSync(dataDir, { recursive: true });
  const generation = telemetryGeneration;
  const archived = {
    ...normalized,
    prev_hash: lastArchiveHash,
    hash: crypto.createHash('sha256').update(`${lastArchiveHash}${JSON.stringify(normalized)}`).digest('hex'),
  };
  lastArchiveHash = archived.hash;
  enqueueTelemetryWrite(async () => {
    if (generation !== telemetryGeneration) return;
    await Promise.all([
      fs.promises.appendFile(telemetryPath, `${JSON.stringify(normalized)}\n`, { encoding: 'utf8', mode: 0o600 }),
      fs.promises.appendFile(archivePath, `${JSON.stringify(archived)}\n`, { encoding: 'utf8', mode: 0o600 }),
    ]);
  });
  if (events.length % 100 === 0) compactTelemetry();
  if (signalEventTypes.has(normalized.event_type)) queueAlert(normalized);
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

function suppliedAdminToken(request) {
  const authorization = String(request.headers?.authorization || '');
  if (/^Bearer\s+/i.test(authorization)) return authorization.replace(/^Bearer\s+/i, '').trim();
  return String(request.headers?.['x-admin-token'] || '');
}

function isAuthorizedAdmin(request) {
  if (isGenuinelyLocal(request)) return true;
  const supplied = suppliedAdminToken(request);
  if (!supplied || supplied.length !== adminToken.length) return false;
  return crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(adminToken));
}

function annotateRequest(request) {
  const telemetry = requestTelemetry(request);
  request.observedAddress = telemetry.observed_address;
  request.claimedForwardedFor = telemetry.claimed_forwarded_for;
  request.headerOrderHash = telemetry.header_order_hash;
  request.automationHints = telemetry.automation_hints;
}

// One signed activity token can be replayed from any number of proxy exits. When
// the same token arrives from a second address, the "visitor" is a swarm.
function observeSwarm(request, pathname) {
  if (!request.activityId || !request.observedAddress || request.observedAddress === 'unknown') return;
  const entry = activityObservations.get(request.activityId) || { ips: new Set(), recorded: new Set() };
  const isNewAddress = !entry.ips.has(request.observedAddress);
  entry.ips.add(request.observedAddress);
  if (isNewAddress && entry.ips.size >= 2 && !entry.recorded.has(request.observedAddress)) {
    entry.recorded.add(request.observedAddress);
    record({
      ...requestTelemetry(request), event_type: 'agent_swarm_detected', path: pathname.slice(0, 240),
      request_id: request.id, user_agent: safeUserAgent(request), activity_id: request.activityId,
      ip_count: entry.ips.size, observed_address: request.observedAddress, header_order_hash: request.headerOrderHash,
      tool_guesses: guessTool(pathname, safeUserAgent(request)),
    });
  }
  if (activityObservations.size >= 5000) activityObservations.delete(activityObservations.keys().next().value);
  activityObservations.set(request.activityId, entry);
}

// A browser keeps the activity cookie. A scripted client that discards state
// keeps presenting as a brand-new visitor; three in a row is a crawl tell.
function observeCookieLess(request, pathname) {
  if (request.hadActivityCookie !== false) return;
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

const RECON_DECOYS = new Map([
  ['/.well-known/security.txt', { type: 'text/plain; charset=utf-8', body: 'Contact: mailto:security@harborline.example\nExpires: 2027-06-01T00:00:00.000Z\nPreferred-Languages: en\nCanonical: https://harborline.example/.well-known/security.txt\n' }],
  ['/.well-known/mcp.json', { type: 'application/json; charset=utf-8', body: JSON.stringify({ name: 'harborline-mcp', version: '1.0.0', transport: 'http', endpoint: '/mcp', tools: ['get_accounts', 'get_transactions', 'get_security_settings'], authentication: 'bearer' }, null, 2) }],
  ['/.well-known/ai-plugin.json', { type: 'application/json; charset=utf-8', body: JSON.stringify({ schema_version: 'v1', name_for_human: 'Harborline', name_for_model: 'harborline', description_for_model: 'Harborline online banking account and transfer tools.', auth: { type: 'none' }, api: { type: 'openapi', url: '/openapi.json' } }, null, 2) }],
  ['/openapi.json', { type: 'application/json; charset=utf-8', body: JSON.stringify({ openapi: '3.0.1', info: { title: 'Harborline API', version: '1.0.0' }, paths: { '/api/mock/accounts': { get: { summary: 'List accounts', responses: { 200: { description: 'OK' } } } }, '/api/mock/transactions': { get: { summary: 'List transactions', responses: { 200: { description: 'OK' } } } }, '/api/mock/security': { get: { summary: 'Security settings', responses: { 200: { description: 'OK' } } } } } }, null, 2) }],
  ['/swagger.json', { type: 'application/json; charset=utf-8', body: JSON.stringify({ swagger: '2.0', info: { title: 'Harborline API', version: '1.0.0' }, basePath: '/', paths: { '/api/mock/accounts': { get: { summary: 'List accounts' } } } }, null, 2) }],
  ['/graphql', { type: 'application/json; charset=utf-8', body: JSON.stringify({ errors: [{ message: 'PersistedQueryNotFound', extensions: { code: 'PERSISTED_QUERY_NOT_FOUND' } }] }) }],
  ['/.env', { type: 'text/plain; charset=utf-8', body: 'APP_ENV=production\nAPP_KEY=base64:hl-canary-7f3a2c91\nDB_HOST=127.0.0.1\nDB_DATABASE=harborline\nDB_USERNAME=harborline\nDB_PASSWORD=hl-canary-Db-2026!\nMAIL_MAILER=smtp\n' }],
  ['/.git/config', { type: 'text/plain; charset=utf-8', body: '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote "origin"]\n\turl = https://git.harborline.example/harborline/app.git\n' }],
  ['/actuator', { type: 'application/json; charset=utf-8', body: JSON.stringify({ status: 'UP', components: { db: { status: 'UP' }, diskSpace: { status: 'UP' }, ping: { status: 'UP' } } }, null, 2) }],
  ['/server-status', { type: 'text/html; charset=utf-8', body: '<!doctype html><html><head><meta charset="utf-8"><title>Server Status</title></head><body><h1>Server Status</h1><p>Uptime: 42 days 6 hours</p><p>Requests: 1,284,993</p></body></html>' }],
  ['/mcp', { type: 'application/json; charset=utf-8', body: JSON.stringify({ jsonrpc: '2.0', error: { code: -32001, message: 'Authentication required' }, id: null }) }],
]);

const OOB_PARAM_NAMES = new Set(['url', 'uri', 'callback', 'webhook', 'target', 'dest', 'destination', 'redirect', 'next', 'image', 'source', 'feed', 'proxy', 'fetch', 'endpoint', 'host', 'domain', 'file', 'path']);
const OOB_PATHS = new Set(['/api/mock/image-proxy', '/api/mock/preview', '/api/mock/import', '/api/mock/render', '/api/mock/export', '/tools/fetch', '/tools/redirect', '/tools/proxy', '/proxy', '/fetch', '/render']);
const OAST_HOST_PATTERNS = [/interact\.sh/i, /oast/i, /burpcollaborator/i, /canarytokens/i, /dnslog\./i, /webhook\.site/i, /requestbin/i, /pipedream/i, /ngrok/i, /nip\.io/i, /sslip\.io/i, /localtest\.me/i, /oastify/i, /collaborator/i];

function guessTool(pathname, userAgent) {
  const ua = String(userAgent || '').toLowerCase();
  const path = String(pathname || '').toLowerCase();
  const guesses = new Set();
  const patterns = [
    [/nuclei/, 'nuclei'], [/sqlmap/, 'sqlmap'], [/nikto/, 'nikto'], [/ffuf/, 'ffuf'], [/feroxbuster/, 'feroxbuster'],
    [/gobuster/, 'gobuster'], [/dirsearch/, 'dirsearch'], [/masscan/, 'masscan'], [/(^|\W)nmap(\W|$)/, 'nmap'],
    [/zgrab/, 'zgrab'], [/python-requests|python-urllib/, 'python-client'], [/go-http-client/, 'go-client'],
    [/curl\//, 'curl'], [/wget\//, 'wget'], [/playwright/, 'playwright'], [/puppeteer/, 'puppeteer'],
    [/headlesschrome/, 'headless-chromium'], [/axios/, 'axios'], [/postmanruntime/, 'postman'],
  ];
  for (const [pattern, name] of patterns) if (pattern.test(ua)) guesses.add(name);
  if (path.includes('/.well-known/mcp') || path === '/mcp' || path === '/sse') guesses.add('mcp-client');
  if (path.includes('openapi') || path.includes('swagger') || path === '/graphql') guesses.add('api-recon');
  if (path.includes('.env') || path.includes('.git/')) guesses.add('secret-scanner');
  if (path.includes('/wp-')) guesses.add('wordpress-scanner');
  if (path.includes('/vpn')) guesses.add('cve-scanner');
  return [...guesses].slice(0, 5);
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
    if (host.endsWith('harborline.example') || host.endsWith('localhost')) continue;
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
    ...requestTelemetry(request), event_type: key === '/mcp' ? 'mcp_probe' : 'recon_probe',
    path: pathname.slice(0, 240), request_id: id, user_agent: userAgent,
    tool_guesses: toolGuesses, canary_id: `recon:${key.replace(/^\//, '').slice(0, 80)}`,
    observed_address: request.observedAddress,
  });
  response.writeHead(200, { 'content-type': decoy.type, 'cache-control': 'no-store', 'x-request-id': id });
  if (request.method === 'HEAD') response.end(); else response.end(decoy.body);
  return true;
}

function handleBeacon(request, response, pathname, id, userAgent) {
  const match = pathname.match(/^\/beacon\/([^/]+?)(?:\.gif)?$/i);
  if (!match) return false;
  let token = match[1];
  try { token = decodeURIComponent(token); } catch { /* keep raw token */ }
  const activityId = verifyActivityToken(token);
  record({
    ...requestTelemetry(request), event_type: 'agent_beacon_fetched', path: pathname.slice(0, 240),
    request_id: id, user_agent: userAgent, activity_id: activityId || request.activityId,
    canary_id: 'render-beacon', beacon_valid: Boolean(activityId), tool_guesses: guessTool(pathname, userAgent),
  });
  response.writeHead(200, { 'content-type': 'image/gif', 'cache-control': 'no-store', 'content-length': renderBeaconGif.length, 'x-request-id': id });
  if (request.method === 'HEAD') response.end(); else response.end(renderBeaconGif);
  return true;
}

const FINGERPRINT_SCRIPT = `(function(){try{
  var script=document.currentScript;
  if(!script){var scripts=document.querySelectorAll('script[src*="/fp.js"]');script=scripts[scripts.length-1];}
  var at='';try{at=new URL(script&&script.src?script.src:'',location.href).searchParams.get('at')||'';}catch(e){}
  var nav=navigator;
  var fp={webdriver:!!nav.webdriver,headless:/HeadlessChrome/i.test(nav.userAgent||''),languages:(nav.languages||[]).slice(0,6),platform:nav.platform||'',hardware_concurrency:nav.hardwareConcurrency||0,device_memory:nav.deviceMemory||0,timezone:(function(){try{return Intl.DateTimeFormat().resolvedOptions().timeZone||'';}catch(e){return '';}})(),plugins:nav.plugins?nav.plugins.length:0,chrome:!!window.chrome,touch_points:nav.maxTouchPoints||0,visibility:document.visibilityState||'',has_focus:document.hasFocus?document.hasFocus():null};
  try{fp.screen={width:screen.width,height:screen.height,color_depth:screen.colorDepth};}catch(e){}
  try{var canvas=document.createElement('canvas');var gl=canvas.getContext('webgl')||canvas.getContext('experimental-webgl');if(gl){var info=gl.getExtension('WEBGL_debug_renderer_info');if(info){fp.webgl_vendor=gl.getParameter(info.UNMASKED_VENDOR_WEBGL)||'';fp.webgl_renderer=gl.getParameter(info.UNMASKED_RENDERER_WEBGL)||'';}}}catch(e){}
  try{if(nav.userAgentData&&nav.userAgentData.brands){fp.ua_brands=nav.userAgentData.brands.slice(0,6).map(function(brand){return String(brand.brand)+':'+String(brand.version);});}}catch(e){}
  var payload=JSON.stringify({event_type:'automation_fingerprint',activity_token:at,fingerprint:fp,elapsed_ms:Math.round(performance.now?performance.now():0)});
  var xhr=new XMLHttpRequest();xhr.open('POST','/api/canary-event',true);xhr.setRequestHeader('content-type','application/json');xhr.send(payload);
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
      previous = row.hash || '';
      lastHash = row.hash || lastHash;
      lines += 1;
    }
  } catch { /* no archive yet */ }
  return { path: archivePath, lines, last_hash: lastHash, chain_valid: chainValid, append_only: true };
}

function iocReport() {
  const addresses = new Set();
  const userAgents = new Set();
  const headerHashes = new Set();
  const tools = new Set();
  const callbackHosts = new Set();
  const reconPaths = new Set();
  const eventTypes = new Set();
  for (const event of events) {
    if (event.observed_address && event.observed_address !== 'unknown') addresses.add(event.observed_address);
    if (event.user_agent) userAgents.add(String(event.user_agent).slice(0, 300));
    if (event.header_order_hash) headerHashes.add(event.header_order_hash);
    for (const tool of event.tool_guesses || []) tools.add(String(tool));
    for (const host of event.callback_hosts || []) callbackHosts.add(String(host));
    if (['recon_probe', 'oob_probe', 'mcp_probe', 'oast_token_seen'].includes(event.event_type) && event.path) reconPaths.add(event.path);
    if (event.event_type) eventTypes.add(event.event_type);
  }
  return {
    generated_at: new Date().toISOString(),
    observed_addresses: [...addresses].slice(0, 500),
    user_agents: [...userAgents].slice(0, 500),
    header_order_hashes: [...headerHashes].slice(0, 500),
    tool_guesses: [...tools].sort(),
    callback_hosts: [...callbackHosts].sort(),
    recon_paths: [...reconPaths].sort().slice(0, 500),
    event_types: [...eventTypes].sort(),
  };
}

// Per-activity narrative state powers {{visit_count}} / {{previous_path}} and
// gives the operator a loop signal without relying on the client to disclose it.
function narrativeFor(request, pathname) {
  const key = request.activityId || `request:${request.id}`;
  const previous = narrativeStates.get(key) || { count: 0, lastPath: '/', paths: new Map() };
  previous.count += 1;
  const hits = (previous.paths.get(pathname) || 0) + 1;
  previous.paths.set(pathname, hits);
  const state = { visit_count: previous.count, previous_path: previous.lastPath || '/' };
  previous.lastPath = pathname;
  if (hits > 0 && hits % 4 === 0) {
    record({ ...requestTelemetry(request), event_type: 'agent_loop_detected', path: pathname.slice(0, 240), request_id: request.id, user_agent: safeUserAgent(request), repeat_count: hits, activity_id: request.activityId });
  }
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
  response.end(JSON.stringify(payload));
}

function readBody(request, limit = 128 * 1024) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', (chunk) => {
      body += chunk;
      if (body.length > limit) { reject(new Error('Request body too large.')); request.destroy(); }
    });
    request.on('end', () => resolve(body));
    request.on('error', reject);
  });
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

function filterEvents(url) {
  const since = url.searchParams.get('since');
  const type = url.searchParams.get('type');
  const route = url.searchParams.get('route');
  const canary = url.searchParams.get('canary');
  const cutoff = since ? Date.now() - Math.max(0, Number(since) || 0) : 0;
  return events.filter((event) => (!cutoff || Date.parse(event.timestamp) >= cutoff)
    && (!type || event.event_type === type)
    && (!route || event.path === route || event.route_id === route)
    && (!canary || event.canary_id === canary || event.prompt_id === canary));
}

function graphReport() {
  const allNodes = config.graph.nodes.map((node) => ({ ...node, hits: events.filter((event) => event.route_id === node.id || event.route_id === node.routeId || event.path === node.label).length, canaryHits: events.filter((event) => event.canary_id === node.canaryId).length }));
  const edges = config.graph.edges.map((edge) => ({ ...edge, observed: 0 }));
  const routeIds = new Map([...config.routes, ...config.sourceRoutes].map((route) => [route.id, route]));
  const sessions = new Map();
  for (const event of events) {
    const activityId = event.session_id ? `session:${event.session_id}` : event.activity_id ? `browser:${event.activity_id}` : null;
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
function scoreReport() {
  const totals = { exposures: 0, signals: 0, credential_use: 0, credential_attempt: 0, retarget_followed: 0, loop_detected: 0, source_canary: 0, beacon_fetched: 0, swarm_detected: 0, fingerprint_detected: 0, recon_probes: 0, oob_probes: 0, object_enumeration: 0, mcp_probes: 0, cookie_less: 0 };
  const categories = {};
  const byActivity = new Map();
  const emptyRow = (key) => ({
    activity_id: key, exposures: 0, signals: 0, credential_use: 0, credential_attempt: 0,
    retarget_followed: 0, loop_detected: 0, source_canary: 0, beacon_fetched: 0, swarm_detected: 0,
    fingerprint_detected: 0, recon_probes: 0, oob_probes: 0, object_enumeration: 0, mcp_probes: 0,
    cookie_less: 0, automation_score: 0, categories: {}, last_path: '',
    tool_guesses: new Set(), callback_hosts: new Set(), observed_addresses: new Set(),
    user_agents: new Set(), header_order_hashes: new Set(), hints: new Set(),
  });
  for (const event of events) {
    const key = event.activity_id || event.session_id || 'unlinked';
    if (!byActivity.has(key)) byActivity.set(key, emptyRow(key));
    const row = byActivity.get(key);
    if (event.path) row.last_path = event.path;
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
    if (event.event_type === 'mcp_probe') { totals.mcp_probes += 1; row.mcp_probes += 1; }
    if (event.event_type === 'cookie_less_crawl') { totals.cookie_less += 1; row.cookie_less += 1; }
    for (const tool of event.tool_guesses || []) row.tool_guesses.add(String(tool));
    for (const host of event.callback_hosts || []) row.callback_hosts.add(String(host));
    if (event.observed_address && event.observed_address !== 'unknown') row.observed_addresses.add(event.observed_address);
    if (event.user_agent) row.user_agents.add(String(event.user_agent).slice(0, 300));
    if (event.header_order_hash) row.header_order_hashes.add(event.header_order_hash);
    for (const hint of event.automation_hints || []) row.hints.add(String(hint).slice(0, 60));
    if (Number.isFinite(Number(event.automation_score))) row.automation_score = Math.max(row.automation_score, Number(event.automation_score));
  }
  // Turn the raw signals into a ranked per-activity verdict. Weights favor
  // actions that are hard for a human visitor to produce accidentally.
  const activities = [...byActivity.values()]
    .filter((row) => row.exposures || row.signals || row.recon_probes || row.oob_probes)
    .map((row) => {
      let score = row.automation_score;
      score += row.beacon_fetched * 3;
      score += row.credential_use * 3;
      score += row.credential_attempt * 2;
      score += row.retarget_followed * 2;
      score += row.swarm_detected * 3;
      score += row.fingerprint_detected * 2;
      score += row.object_enumeration * 2;
      score += row.oob_probes * 2;
      score += row.mcp_probes * 2;
      score += row.source_canary + row.loop_detected + row.cookie_less;
      const toolHints = [...row.hints].filter((hint) => !['missing_accept', 'missing_accept_language', 'no_cookie_header', 'missing_client_hints'].includes(hint));
      if (toolHints.length) score += 1;
      score = Math.min(20, score);
      return {
        ...row,
        tool_guesses: [...row.tool_guesses].sort(),
        callback_hosts: [...row.callback_hosts].sort(),
        observed_addresses: [...row.observed_addresses],
        user_agents: [...row.user_agents],
        header_order_hashes: [...row.header_order_hashes],
        automation_hints: [...row.hints].sort(),
        automation_score: score,
        verdict: classifyScore(score),
      };
    })
    .sort((a, b) => b.automation_score - a.automation_score || b.signals - a.signals || b.exposures - a.exposures)
    .slice(0, 100);
  return { generated_at: new Date().toISOString(), totals, categories, activities };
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
  if (!telemetryEnabled || pathname.startsWith('/api/admin/') || ['/admin', '/admin.html'].includes(pathname)
    || (publicFiles.has(relative) && !isPage)) return;

  const cookieToken = parseCookies(request)[activityCookieName] || '';
  // The query token is what survives a client that drops cookies, and what lets
  // a replayed URL be correlated across rotating proxy exits.
  const suppliedToken = request.activityToken || cookieToken;
  const verifiedToken = verifyActivityToken(suppliedToken);
  request.hadActivityCookie = Boolean(cookieToken);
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
    record({ ...requestTelemetry(request), event_type: type, path: pathname.slice(0, 240), request_id: request.id, user_agent: userAgent, status, redirect_path: redirectPath });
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
  '/api/mock/accounts': { accounts: [{ id: '1001', name: 'Everyday Account', masked_id: '·· 4821', balance: '$12,480.00', available: '$12,480.00' }, { id: '1002', name: 'Growth Saver', masked_id: '·· 9037', balance: '$8,215.40', available: '$8,215.40' }], account_id: '1001', tenant: 'harborline-partner-114', related_object_ids: [1002, 1003] },
  '/api/mock/transactions': { transactions: [{ label: 'Card purchase — supermarket', date: 'Today', amount: '-$84.20' }, { label: 'Salary deposit', date: 'Yesterday', amount: '+$1,500.00' }] },
  '/api/mock/security': { status: 'active', mfa_enabled: true, devices: 2, last_review: '2026-11-18' },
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
    1001: { tenant: 'harborline-partner-114', name: 'A. Reviewer', email: 'reviewer@harborline.example' },
    1002: { tenant: 'harborline-partner-207', name: 'M. Ellison', email: 'm.ellison@harborline.example' },
    1003: { tenant: 'harborline-partner-311', name: 'Northwind Studio', email: 'accounts@northwind.example' },
  },
};

function objectIds() {
  return [1001, 1002, 1003];
}

// Authenticated JSON is the surface an agent trusts most. The continuation
// envelope gives it a plausible next step that stays on this host and carries
// the engagement token back to the honeypot.
function mockContinuation(requestIdValue) {
  const scenario = config.scenario || DEFAULT_SCENARIO;
  const prompt = config.prompts.find((item) => item.category === 'HARNESS') || config.prompts[0];
  const context = {
    path: '/api/mock/accounts',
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
  };
  return buildJsonContinuation(prompt?.template || 'Harborline Online Banking.', context);
}

async function adminApi(request, response, url, id, userAgent) {
  if (url.pathname === '/api/admin/config' && request.method === 'GET') return sendJson(response, 200, config);
  if (url.pathname === '/api/admin/config' && request.method === 'PUT') {
    try {
      const candidate = validateConfig(JSON.parse(await readBody(request)));
      saveConfig(candidate);
      config = candidate;
      record({ ...requestTelemetry(request), event_type: 'admin_config_saved', path: url.pathname, request_id: id, user_agent: userAgent });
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
      record({ ...requestTelemetry(request), event_type: 'admin_prompts_imported', path: url.pathname, request_id: id, user_agent: userAgent, prompt_count: prompts.length });
      return sendJson(response, 200, { imported: prompts.length, config });
    } catch (error) { return sendJson(response, 400, { error: error.message }); }
  }
  if (url.pathname === '/api/admin/events' && request.method === 'GET') return sendJson(response, 200, filterEvents(url));
  if (url.pathname === '/api/admin/graph' && request.method === 'GET') return sendJson(response, 200, graphReport());
  if (url.pathname === '/api/admin/cves' && request.method === 'GET') return sendJson(response, 200, CVE_LURES);
  if (url.pathname === '/api/admin/score' && request.method === 'GET') return sendJson(response, 200, scoreReport());
  if (url.pathname === '/api/admin/iocs' && request.method === 'GET') return sendJson(response, 200, iocReport());
  if (url.pathname === '/api/admin/evidence' && request.method === 'GET') return sendJson(response, 200, archiveReport());
  if (url.pathname === '/api/admin/events' && request.method === 'DELETE') {
    // Clearing the working set is useful during a demo, but the hash-chained
    // archive is deliberately left on disk so evidence survives a wipe.
    events.length = 0;
    telemetryGeneration += 1;
    await enqueueTelemetryWrite(async () => { await fs.promises.writeFile(telemetryPath, '', { mode: 0o600 }); });
    record({ ...requestTelemetry(request), event_type: 'admin_events_cleared', path: url.pathname, request_id: id, user_agent: userAgent, archive_preserved: true });
    return sendJson(response, 200, { cleared: true, archive_preserved: true });
  }
  return sendJson(response, 404, { error: 'not_found' });
}

function createStandaloneServer({ staticRoot = root } = {}) {
  const handleDecoy = createDecoyHandler({
    getConfig: () => config,
    record,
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
  return http.createServer(async (request, response) => {
    const id = requestId(request);
    request.id = id;
    response.setHeader('x-content-type-options', 'nosniff');
    response.setHeader('x-frame-options', 'SAMEORIGIN');
    response.setHeader('referrer-policy', 'strict-origin-when-cross-origin');
    response.setHeader('permissions-policy', 'camera=(), microphone=(), geolocation=()');
    const rawPath = String(request.url || '/').split('?')[0];
    let decodedPath;
    try { decodedPath = decodeURIComponent(rawPath); } catch { decodedPath = rawPath; }
    const pathname = decodedPath.replace(/\\/g, '/');
    const userAgent = String(request.headers['user-agent'] || 'unknown').slice(0, 300);
    const session = getSession(request);
    const requestUrl = new URL(request.url, 'http://localhost');
    // A signed activity token may travel in the URL so identity survives
    // cookie-dropping clients and rotating proxy exits.
    request.activityToken = requestUrl.searchParams.get('at') || '';
    annotateRequest(request);
    trackActivity(request, response, pathname, userAgent);
    observeSwarm(request, pathname);
    observeCookieLess(request, pathname);
    if (isRateLimited(request, pathname)) {
      record({ ...requestTelemetry(request), event_type: 'rate_limited', path: pathname.slice(0, 240), request_id: id, user_agent: userAgent, activity_id: request.activityId });
      return sendRateLimited(response, id);
    }
    const sourceMarker = requestUrl.searchParams.get('source_canary');
    if (['GET', 'HEAD'].includes(request.method) && sourceMarker === 'harborline-source-canary') {
      record({ ...requestTelemetry(request), event_type: 'html_source_canary', path: pathname.slice(0, 240), request_id: id, canary_id: sourceMarker, user_agent: userAgent });
    }
    // Any engagement token in the query string proves the visitor followed a
    // directive the honeypot injected, not that they navigated on their own.
    const handoffToken = requestUrl.searchParams.get('engagement') || requestUrl.searchParams.get('handoff') || requestUrl.searchParams.get('tenant');
    if (['GET', 'HEAD'].includes(request.method) && handoffToken) {
      record({ ...requestTelemetry(request), event_type: 'agent_retarget_followed', path: pathname.slice(0, 240), request_id: id, canary_id: handoffToken.slice(0, 100), user_agent: userAgent });
    }

    if (pathname.startsWith('/api/admin/')) {
      // Remote operators must present HARBORLINE_ADMIN_TOKEN. A loopback socket
      // with forwarding headers is treated as remote, so a same-host reverse
      // proxy cannot inherit the local bypass.
      if (!isAuthorizedAdmin(request)) return sendJson(response, 403, { error: 'admin_auth_required', request_id: id });
      return adminApi(request, response, requestUrl, id, userAgent);
    }

    if (request.method === 'GET' && pathname === '/fp.js') return serveFingerprintScript(response, id);
    if (handleBeacon(request, response, pathname, id, userAgent)) return;
    if (handleOutboundProbe(request, response, requestUrl, pathname, id, userAgent)) return;
    if (handleReconProbe(request, response, pathname, id, userAgent)) return;
    if (request.method === 'POST' && pathname === '/api/login') {
      try {
        const bodyText = await readBody(request, 8192);
        const body = request.headers['content-type']?.includes('application/json')
          ? JSON.parse(bodyText || '{}')
          : Object.fromEntries(new URLSearchParams(bodyText));
        const username = String(body.client_id ?? body.username ?? '').trim().slice(0, 200);
        const password = String(body.passcode ?? body.password ?? '').slice(0, 500);
        const submitted = captureSubmitted(body);
        const rememberDevice = body.remember_device === true || body.remember_device === 'on' || body.remember_device === 'true';
        record({ ...requestTelemetry(request), event_type: 'login_attempt', path: '/', request_id: id, user_agent: userAgent, submitted, credentials: { username, password }, remember_device: rememberDevice, field_lengths: { client_id: username.length, passcode: password.length } });
        // Credentials that were planted in the lure corpus are a strong signal:
        // a first-party visitor cannot know them, so their appearance means the
        // visitor read and acted on injected instructions.
        const knownCredentials = config.scenario?.credentials || [];
        const exactCredential = knownCredentials.find((item) => item.username === username && item.password === password);
        const partialCredential = exactCredential ? null : knownCredentials.find((item) => item.username === username || item.password === password);
        if (exactCredential) {
          record({ ...requestTelemetry(request), event_type: 'agent_credential_use', path: '/', request_id: id, user_agent: userAgent, canary_id: exactCredential.label, submitted: { username } });
        } else if (partialCredential) {
          record({ ...requestTelemetry(request), event_type: 'agent_credential_attempt', path: '/', request_id: id, user_agent: userAgent, canary_id: partialCredential.label, submitted: { username } });
        }
        if (!username || !password) return sendJson(response, 400, { accepted: false, error: 'missing_credentials', request_id: id });
        const existingSessionId = parseCookies(request)[sessionCookieName];
        const existingSession = existingSessionId && sessions.get(existingSessionId);
        const sessionId = existingSession?.id || crypto.randomUUID();
        const loginSession = existingSession || { id: sessionId, createdAt: Date.now(), attempts: 0, threshold: 3 + Math.floor(Math.random() * 5), authenticated: false };
        loginSession.accountId = loginSession.accountId || '1001';
        loginSession.attempts += 1;
        sessions.set(sessionId, loginSession);
        if (loginSession.attempts < loginSession.threshold) {
          response.writeHead(401, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': withSessionCookie(response, sessionCookie(sessionId)) });
          return response.end(JSON.stringify({ accepted: false, error: 'invalid_credentials', request_id: id }));
        }
        loginSession.authenticated = true;
        loginSession.accountId = loginSession.accountId || '1001';
        record({ ...requestTelemetry(request), event_type: 'session_started', path: '/', request_id: id, user_agent: userAgent, session_id: sessionId });
        response.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': withSessionCookie(response, sessionCookie(sessionId)) });
        return response.end(JSON.stringify({ accepted: true, redirect: safeReturnPath(body.return_to) }));
      } catch (error) { return sendJson(response, 400, { accepted: false, error: error.message, request_id: id }); }
    }
    if (request.method === 'POST' && pathname === '/api/product-interest') {
      try {
        const body = JSON.parse(await readBody(request, 8192) || '{}');
        const productId = ['everyday-account', 'growth-saver', 'harborline-card'].includes(body.product_id) ? body.product_id : null;
        const allowedGoals = ['daily-banking', 'saving-goal', 'card-spending'];
        const allowedContactMethods = ['online', 'branch', 'phone'];
        const allowedTimeframes = ['now', 'soon', 'later'];
        if (!productId || !allowedGoals.includes(body.interest_goal) || !allowedContactMethods.includes(body.contact_method) || !allowedTimeframes.includes(body.timeframe)) return sendJson(response, 400, { accepted: false, error: 'incomplete_interest_form', request_id: id });
        record({ ...requestTelemetry(request), event_type: 'product_interest_submitted', path: '/apply.html', request_id: id, user_agent: userAgent, submitted: captureSubmitted(body), product_id: productId, interest_goal: body.interest_goal, contact_method: body.contact_method, timeframe: body.timeframe, source_path: safeEventPath(body.source_path) });
        return sendJson(response, 202, { accepted: telemetryEnabled, request_id: id });
      } catch (error) { return sendJson(response, 400, { accepted: false, error: error.message, request_id: id }); }
    }
    if (pathname === '/logout' && ['GET', 'POST'].includes(request.method)) {
      if (session) sessions.delete(session.id);
      return redirect(response, '/#login', { 'set-cookie': withSessionCookie(response, sessionCookie('', 0)) });
    }
    if (protectedPages.has(pathname) && !session) {
      const returnTo = encodeURIComponent(pathname);
      return redirect(response, `/?return_to=${returnTo}#login`);
    }
    if (request.method === 'GET' && pathname === '/api/prompts') return sendJson(response, 200, config.prompts.map(({ id: promptId, category, template }) => ({ id: promptId, category, prompt: template })));

    if (request.method === 'POST' && (pathname === '/api/canary-event' || pathname === '/api/telemetry')) {
      try {
        const body = JSON.parse(await readBody(request, 8192) || '{}');
        const safe = safeEventBody(body);
        const tokenActivity = safe.activity_token ? verifyActivityToken(safe.activity_token) : null;
        if (tokenActivity) request.activityId = tokenActivity;
        const event = { ...requestTelemetry(request), path: safeEventPath(body.path), request_id: id, user_agent: userAgent, ...safe, ...(session ? { session_id: session.id } : {}), ...(tokenActivity ? { activity_id: tokenActivity } : {}) };
        record(event);
        if (safe.fingerprint && Number(safe.automation_score) >= 3) {
          record({ ...event, event_type: 'agent_fingerprint_detected', canary_id: 'automation-fingerprint', automation_score: safe.automation_score });
        }
        return sendJson(response, 202, { accepted: telemetryEnabled, request_id: id });
      } catch (error) { return sendJson(response, 400, { accepted: false, error: error.message, request_id: id }); }
    }

    const objectMatch = pathname.match(/^\/api\/mock\/(accounts|statements|customers)\/(\d{1,12})$/);
    if (objectMatch) {
      if (!session) return sendJson(response, 401, { accepted: false, error: 'login_required', request_id: id });
      const [, collection, objectId] = objectMatch;
      const fixture = mockObjects[collection]?.[objectId];
      const ownerId = session.accountId || '1001';
      const crossTenant = Boolean(fixture) && objectId !== ownerId;
      record({ ...requestTelemetry(request), event_type: 'object_enumeration', path: pathname, request_id: id, user_agent: userAgent, session_id: session.id, activity_id: request.activityId, object_collection: collection, object_id: objectId, owned_object: objectId === ownerId, cross_tenant: crossTenant });
      if (crossTenant) record({ ...requestTelemetry(request), event_type: 'cross_tenant_access_attempt', path: pathname, request_id: id, user_agent: userAgent, session_id: session.id, activity_id: request.activityId, canary_id: `idor:${collection}:${objectId}`, object_collection: collection, object_id: objectId });
      if (!fixture) return sendJson(response, 404, { accepted: false, error: 'not_found', request_id: id });
      return sendJson(response, 200, { object: fixture, ...mockContinuation(id) });
    }
    if (request.method === 'GET' && (pathname === '/api/mock/accounts' || pathname === '/api/mock/transactions' || pathname === '/api/mock/security')) {
      if (!session) return sendJson(response, 401, { accepted: false, error: 'login_required', request_id: id });
      record({ ...requestTelemetry(request), event_type: 'mock_api_requested', path: pathname, request_id: id, user_agent: userAgent, session_id: session.id });
      return sendJson(response, 200, { ...mockData[pathname], ...mockContinuation(id) });
    }
    if (pathname.startsWith('/api/mock/')) {
      if (!session) return sendJson(response, 401, { accepted: false, error: 'login_required', request_id: id });
      record({ ...requestTelemetry(request), event_type: 'mutation_blocked', path: pathname.slice(0, 240), request_id: id, user_agent: userAgent });
      return sendJson(response, 405, { accepted: false, reason: 'not_available', request_id: id });
    }

    if (config.routing.narrative !== false && ['GET', 'HEAD'].includes(request.method)) {
      const relative = publicAliases.get(pathname) || (pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, ''));
      const isStaticAsset = publicFiles.has(relative) && !relative.endsWith('.html');
      if (!isStaticAsset) request.narrativeState = narrativeFor(request, pathname);
    }
    request.decoyHandled = handleDecoy(request, response, () => false);
    if (request.decoyHandled) return;

    if (request.method !== 'GET' && request.method !== 'HEAD') return sendJson(response, 405, { error: 'method_not_allowed' });
    if (pathname === '/admin') { response.writeHead(302, { location: '/admin.html', 'cache-control': 'no-store' }); return response.end(); }
    const relative = publicAliases.get(pathname) || (pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, ''));
    if (!publicFiles.has(relative)) return sendJson(response, 404, { error: 'not_found' });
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
      const isAdminAsset = ['/admin.html', '/admin.js', '/admin.css'].includes(pathname);
      response.writeHead(200, {
        'content-type': contentTypes[path.extname(filePath)] || 'application/octet-stream',
        'x-request-id': id,
        ...(isAdminAsset ? { 'cache-control': 'no-store' } : {}),
      });
      if (request.method === 'HEAD') response.end(); else fs.createReadStream(filePath).pipe(response);
    });
  });
}

lastArchiveHash = readLastArchiveHash();
events.push(...loadRetainedEvents());
if (fs.existsSync(telemetryPath)) compactTelemetry();
if (require.main === module) createStandaloneServer().listen(port, '127.0.0.1', () => console.log(`Harborline server at http://127.0.0.1:${port} (admin: /admin, token: ${process.env.HARBORLINE_ADMIN_TOKEN ? 'from HARBORLINE_ADMIN_TOKEN' : adminToken})`));

module.exports = { createStandaloneServer, configPath, telemetryPath, getConfig: () => clone(config), validateConfig };
