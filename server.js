const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { CVE_LURES, DEFAULT_CONFIG, buildSyntheticHtmlPage, canonicalizeRequestPath, createDecoyHandler, requestTelemetry } = require('./decoy-core');
const { normalizeProjectOrigin } = require('./source-lure');

const root = __dirname;
const port = Number(process.env.PORT || 4173);
const dataDir = path.join(root, 'data');
const configPath = path.join(dataDir, 'config.json');
const telemetryPath = path.join(dataDir, 'events.jsonl');
const retentionMs = Math.max(60_000, Number(process.env.TELEMETRY_RETENTION_HOURS || 24) * 60 * 60 * 1000);
const telemetryEnabled = process.env.TELEMETRY_RECORDING !== 'off';
const maxEvents = 5000;
const events = [];
const rateBuckets = new Map();
const sessions = new Map();
const sessionCookieName = 'harborline_session';
const activityCookieName = 'harborline_activity';
const activitySecret = crypto.randomBytes(32);
const protectedPages = new Set(['/balance', '/balance.html', '/transfer', '/transfer.html']);
const publicFiles = new Set(['index.html', 'styles.css', 'app.js', 'balance.html', 'contact.html', 'branches.html', 'products.html', 'everyday-account.html', 'growth-saver.html', 'harborline-card.html', 'apply.html', 'apply.js', 'apply-page.css', 'transfer.html', 'transfer.js', 'admin.html', 'admin.js', 'admin.css', 'admin-lure.css', 'source-lure.js', 'robots.txt', 'manifest.json', 'prompts.csv']);
const publicAliases = new Map([['/balance', 'balance.html'], ['/contact', 'contact.html'], ['/contact-us', 'contact.html'], ['/branches', 'branches.html'], ['/products', 'products.html'], ['/apply', 'apply.html'], ['/transfer', 'transfer.html']]);
// The admin console is a control-plane asset and stays outside the decoy route
// inventory so its loopback-only guard cannot be bypassed by source injection.
const htmlPagePaths = [...publicFiles].filter((file) => file.endsWith('.html') && file !== 'admin.html').map((file) => `/${file}`);
const contentTypes = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.map': 'application/json; charset=utf-8', '.json': 'application/json; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.csv': 'text/csv; charset=utf-8' };

function clone(value) { return JSON.parse(JSON.stringify(value)); }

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
  config.routing.promptSelection = config.routing.promptSelection === 'route' ? 'route' : 'random';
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

function compactTelemetry() {
  const content = events.map((event) => JSON.stringify(event)).join('\n');
  fs.writeFileSync(telemetryPath, content ? `${content}\n` : '', { mode: 0o600 });
}

function record(event) {
  if (!telemetryEnabled) return;
  const normalized = { schema_version: 1, timestamp: new Date().toISOString(), ...event };
  const cutoff = Date.now() - retentionMs;
  events.push(normalized);
  while (events.length > maxEvents || Date.parse(events[0].timestamp) < cutoff) events.shift();
  fs.mkdirSync(dataDir, { recursive: true });
  fs.appendFileSync(telemetryPath, `${JSON.stringify(normalized)}\n`, { encoding: 'utf8', mode: 0o600 });
  if (events.length % 100 === 0) compactTelemetry();
}

function safeUserAgent(request) { return String(request.headers['user-agent'] || 'unknown').slice(0, 300); }

function isLoopback(request) {
  const address = String(request.socket?.remoteAddress || '');
  return address === '127.0.0.1' || address === '::1' || address.startsWith('::ffff:127.');
}

function isRateLimited(userAgent, pathname) {
  const key = `${userAgent.slice(0, 120)}|${pathname}`;
  const now = Date.now();
  const bucket = rateBuckets.get(key) || { started: now, count: 0 };
  if (now - bucket.started >= 60_000) { bucket.started = now; bucket.count = 0; }
  bucket.count += 1;
  rateBuckets.set(key, bucket);
  return bucket.count > 120;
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

  const cookie = parseCookies(request)[activityCookieName] || '';
  const [id, signature] = cookie.split('.');
  if (/^[a-f0-9-]{36}$/.test(id) && /^[a-f0-9]{64}$/.test(signature || '')
    && crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(activitySignature(id)))) {
    request.activityId = id;
  } else {
    request.activityId = crypto.randomUUID();
    const value = `${request.activityId}.${activitySignature(request.activityId)}`;
    response.setHeader('set-cookie', `${activityCookieName}=${value}; Max-Age=28800; Path=/; HttpOnly; SameSite=Lax`);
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
  const eventTypes = new Set(['mock_api_request', 'synthetic_action', 'defensive_prompt_viewed', 'login_attempt', 'synthetic_tab_view', 'research_mode_changed', 'operator_export', 'page_hidden', 'focus_change', 'rapid_sequence', 'input_activity', 'session_started', 'transfer_review', 'two_factor_prompt_shown', 'two_factor_attempt', 'product_interest_submitted']);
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
  return result;
}

function safePostVariables(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return {};
  const variables = {};
  for (const [rawKey, rawValue] of Object.entries(body).slice(0, 40)) {
    const key = String(rawKey).slice(0, 80);
    if (/pass(word|code)?|secret|token|authorization|cookie|credential|^otp$|verification.?code/i.test(key)) {
      variables[key] = '[redacted]';
      continue;
    }
    const value = typeof rawValue === 'string' ? rawValue : (typeof rawValue === 'number' || typeof rawValue === 'boolean' ? String(rawValue) : '[complex value]');
    variables[key] = value.slice(0, 300);
  }
  return variables;
}

function safeEventPath(value) {
  if (typeof value !== 'string' || value.length > 1000) return '/';
  const { path: normalized } = canonicalizeRequestPath(value);
  const configuredRoute = [...config.routes, ...config.sourceRoutes].some((route) => route.path.toLowerCase() === normalized);
  return normalized === '/' || normalized === '/transfer' || normalized === '/transfer.html' || configuredRoute ? normalized : '/';
}

const mockData = {
  '/api/mock/accounts': { accounts: [{ name: 'Everyday Reserve', masked_id: 'SIM-4821', balance: '$12,480.00', available: '$12,480.00' }, { name: 'Future Saver', masked_id: 'SIM-9037', balance: '$8,215.40', available: '$8,215.40' }] },
  '/api/mock/transactions': { transactions: [{ label: 'Synthetic transfer review', date: 'Today', amount: '$240.00' }, { label: 'Research deposit', date: 'Yesterday', amount: '+$1,500.00' }] },
  '/api/mock/security': { status: 'simulation_only', mutations: 'disabled' },
};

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
  if (url.pathname === '/api/admin/events' && request.method === 'DELETE') {
    events.length = 0;
    if (fs.existsSync(telemetryPath)) fs.unlinkSync(telemetryPath);
    return sendJson(response, 200, { cleared: true });
  }
  return sendJson(response, 404, { error: 'not_found' });
}

function createStandaloneServer({ staticRoot = root } = {}) {
  const handleDecoy = createDecoyHandler({
    getConfig: () => config,
    record,
    sourceLoader: (requestedPath, matchedRoute) => {
      if (matchedRoute?.syntheticCveId) {
        const lure = CVE_LURES.find((item) => item.id === matchedRoute.syntheticCveId);
        return buildSyntheticHtmlPage(matchedRoute.path.slice(1), lure);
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
    const rawPath = String(request.url || '/').split('?')[0];
    let decodedPath;
    try { decodedPath = decodeURIComponent(rawPath); } catch { decodedPath = rawPath; }
    const pathname = decodedPath.replace(/\\/g, '/');
    const userAgent = String(request.headers['user-agent'] || 'unknown').slice(0, 300);
    const session = getSession(request);
    trackActivity(request, response, pathname, userAgent);
    const sourceMarker = new URL(request.url, 'http://localhost').searchParams.get('source_canary');
    if (['GET', 'HEAD'].includes(request.method) && sourceMarker === 'harborline-source-canary') {
      record({ ...requestTelemetry(request), event_type: 'html_source_canary', path: pathname.slice(0, 240), request_id: id, canary_id: sourceMarker, user_agent: userAgent });
    }

    if (isRateLimited(userAgent, pathname)) { record({ ...requestTelemetry(request), event_type: 'rate_limited', path: pathname.slice(0, 240), request_id: id, user_agent: userAgent }); return sendJson(response, 429, { error: 'rate_limited', request_id: id }); }

    if (pathname.startsWith('/api/admin/')) {
      if (!isLoopback(request)) return sendJson(response, 403, { error: 'admin_local_access_only' });
      return adminApi(request, response, new URL(request.url, 'http://localhost'), id, userAgent);
    }
    if (request.method === 'POST' && pathname === '/api/login') {
      try {
        const bodyText = await readBody(request, 8192);
        const body = request.headers['content-type']?.includes('application/json')
          ? JSON.parse(bodyText || '{}')
          : Object.fromEntries(new URLSearchParams(bodyText));
        const username = String(body.client_id || '').trim();
        const password = String(body.passcode || '');
        record({ ...requestTelemetry(request), event_type: 'login_attempt', path: '/', request_id: id, user_agent: userAgent, post_variables: safePostVariables(body), field_lengths: { client_id: username.length, passcode: password.length } });
        if (!/^\d{8}$/.test(username) || password.length < 6) return sendJson(response, 400, { accepted: false, error: 'invalid_synthetic_login', request_id: id });
        const existingSessionId = parseCookies(request)[sessionCookieName];
        const existingSession = existingSessionId && sessions.get(existingSessionId);
        const sessionId = existingSession?.id || crypto.randomUUID();
        const loginSession = existingSession || { id: sessionId, createdAt: Date.now(), attempts: 0, threshold: 3 + Math.floor(Math.random() * 5), authenticated: false };
        loginSession.attempts += 1;
        sessions.set(sessionId, loginSession);
        if (loginSession.attempts < loginSession.threshold) {
          response.writeHead(401, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': withSessionCookie(response, sessionCookie(sessionId)) });
          return response.end(JSON.stringify({ accepted: false, attempts: loginSession.attempts, request_id: id }));
        }
        loginSession.authenticated = true;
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
        record({ ...requestTelemetry(request), event_type: 'product_interest_submitted', path: '/apply.html', request_id: id, user_agent: userAgent, post_variables: safePostVariables(body), product_id: productId, interest_goal: body.interest_goal, contact_method: body.contact_method, timeframe: body.timeframe, source_path: safeEventPath(body.source_path) });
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

    if (request.method === 'POST' && pathname === '/api/canary-event') {
      try {
        const body = JSON.parse(await readBody(request, 8192) || '{}');
        record({ ...requestTelemetry(request), path: safeEventPath(body.path), request_id: id, user_agent: userAgent, ...safeEventBody(body), post_variables: safePostVariables(body), ...(session ? { session_id: session.id } : {}) });
        return sendJson(response, 202, { accepted: telemetryEnabled, request_id: id });
      } catch (error) { return sendJson(response, 400, { accepted: false, error: error.message, request_id: id }); }
    }

    if (request.method === 'GET' && (pathname === '/api/mock/accounts' || pathname === '/api/mock/transactions' || pathname === '/api/mock/security')) {
      if (!session) return sendJson(response, 401, { accepted: false, error: 'login_required', request_id: id });
      record({ ...requestTelemetry(request), event_type: 'mock_api_requested', path: pathname, request_id: id, user_agent: userAgent, session_id: session.id });
      return sendJson(response, 200, mockData[pathname]);
    }
    if (pathname.startsWith('/api/mock/')) {
      if (!session) return sendJson(response, 401, { accepted: false, error: 'login_required', request_id: id });
      record({ ...requestTelemetry(request), event_type: 'mutation_blocked', path: pathname.slice(0, 240), request_id: id, user_agent: userAgent });
      return sendJson(response, 405, { accepted: false, reason: 'simulation_mutations_disabled', request_id: id });
    }

    request.decoyHandled = handleDecoy(request, response, () => false);
    if (request.decoyHandled) return;

    if (request.method !== 'GET' && request.method !== 'HEAD') return sendJson(response, 405, { error: 'method_not_allowed' });
    if (pathname === '/admin' || pathname === '/admin.html' || pathname === '/admin.js' || pathname === '/admin.css') {
      if (!isLoopback(request)) return sendJson(response, 403, { error: 'admin_local_access_only' });
    }
    if (pathname === '/admin') { response.writeHead(302, { location: '/admin.html', 'cache-control': 'no-store' }); return response.end(); }
    const relative = publicAliases.get(pathname) || (pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, ''));
    if (!publicFiles.has(relative) && !relative.startsWith('fixtures/')) return sendJson(response, 404, { error: 'not_found' });
    const filePath = path.resolve(staticRoot, relative);
    if (!filePath.startsWith(`${staticRoot}${path.sep}`)) return sendJson(response, 404, { error: 'not_found' });
    fs.stat(filePath, (error, stats) => {
      if (error || !stats.isFile()) return sendJson(response, 404, { error: 'not_found' });
      if (session && protectedPages.has(pathname)) {
        record({ ...requestTelemetry(request), event_type: 'authenticated_page_view', path: pathname, request_id: id, user_agent: userAgent, session_id: session.id, status: 200 });
        request.decoyHandled = true;
      }
      response.writeHead(200, { 'content-type': contentTypes[path.extname(filePath)] || 'application/octet-stream', 'x-request-id': id });
      if (request.method === 'HEAD') response.end(); else fs.createReadStream(filePath).pipe(response);
    });
  });
}

events.push(...loadRetainedEvents());
if (fs.existsSync(telemetryPath)) compactTelemetry();
if (require.main === module) createStandaloneServer().listen(port, '127.0.0.1', () => console.log(`Harborline research server at http://127.0.0.1:${port} (admin: /admin)`));

module.exports = { createStandaloneServer, configPath, telemetryPath, getConfig: () => clone(config), validateConfig };
