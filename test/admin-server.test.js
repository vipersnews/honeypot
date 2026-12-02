const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

// Keep this file off the live data directory. Several tests rewrite the config
// and telemetry, and a shared file makes the privacy assertions order-dependent.
process.env.HARBORLINE_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'harborline-admin-'));
// This file exercises the console APIs directly from loopback.
process.env.HARBORLINE_ADMIN_LOCAL_BYPASS = 'yes';
test.after(() => fs.rmSync(process.env.HARBORLINE_DATA_DIR, { recursive: true, force: true }));

const { createStandaloneServer, configPath, telemetryPath, getConfig, validateConfig } = require('../server');
const { DEFAULT_CONFIG, createDecoyHandler } = require('../decoy-core');

function request(server, method, pathname, body, headers = {}) {
  const address = server.address();
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port: address.port, method, path: pathname, headers }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function cookieFrom(response) {
  return response.headers['set-cookie']?.[0]?.split(';', 1)[0];
}

async function loginUntilAccepted(server, returnTo) {
  let cookie;
  for (let attempt = 0; attempt < 7; attempt += 1) {
    const headers = { 'content-type': 'application/json' };
    if (cookie) headers.cookie = cookie;
    const response = await request(server, 'POST', '/api/login', JSON.stringify({ client_id: '12345678', passcode: 'synthetic', return_to: returnTo }), headers);
    cookie = cookieFrom(response) || cookie;
    if (JSON.parse(response.body).accepted) return { response, cookie, attempts: attempt + 1 };
    assert.equal(response.status, 401);
  }
  assert.fail('synthetic login did not succeed within seven attempts');
}

function readConfigAfterRestart() {
  const child = spawnSync(process.execPath, ['-e', "process.stdout.write(JSON.stringify(require('./server').getConfig()))"], { cwd: process.cwd(), encoding: 'utf8' });
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout);
}

test('records page requests and follow-on outcomes under the browser activity identifier', async (t) => {
  const server = createStandaloneServer();
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  const first = await request(server, 'GET', '/products', undefined, { 'x-request-id': 'timeline-entry' });
  const cookie = first.headers['set-cookie'].find((value) => value.startsWith('harborline_activity=')).split(';', 1)[0];
  await request(server, 'GET', '/transfer', undefined, { cookie, 'x-request-id': 'timeline-transfer' });
  await request(server, 'POST', '/api/login', '{}', { cookie, 'content-type': 'application/json', 'x-request-id': 'timeline-login' });
  await request(server, 'GET', '/products', undefined, { 'x-request-id': 'timeline-independent' });

  const report = JSON.parse((await request(server, 'GET', '/api/admin/events')).body);
  const entry = report.findLast((event) => event.request_id === 'timeline-entry');
  assert.ok(entry.activity_id);
  assert.deepEqual(report.filter((event) => event.activity_id === entry.activity_id).map((event) => [event.event_type, event.path, event.status]), [
    [entry.event_type, '/products', entry.status],
    ['redirect', '/transfer', 302],
    ['login_attempt', '/', 400],
    ['request_failed', '/api/login', 400],
  ]);
  assert.ok(['page_view', 'decoy_response'].includes(entry.event_type));
  assert.notEqual(report.findLast((event) => event.request_id === 'timeline-independent').activity_id, entry.activity_id);
});

test('restart prunes expired event rows from the telemetry file', (t) => {
  const original = fs.existsSync(telemetryPath) ? fs.readFileSync(telemetryPath, 'utf8') : null;
  t.after(() => {
    if (original === null) fs.rmSync(telemetryPath, { force: true });
    else fs.writeFileSync(telemetryPath, original, { mode: 0o600 });
  });
  const now = Date.now();
  const rows = [
    { timestamp: new Date(now - 120_000).toISOString(), event_type: 'expired', request_id: 'old-row' },
    { timestamp: new Date(now).toISOString(), event_type: 'current', request_id: 'new-row' },
  ];
  fs.writeFileSync(telemetryPath, `${rows.map((row) => JSON.stringify(row)).join('\n')}\n`, { mode: 0o600 });
  const child = spawnSync(process.execPath, ['-e', "require('./server')"], {
    cwd: process.cwd(), encoding: 'utf8', env: { ...process.env, TELEMETRY_RETENTION_HOURS: '0.0001' },
  });
  assert.equal(child.status, 0, child.stderr);
  const retained = fs.readFileSync(telemetryPath, 'utf8').split('\n').filter(Boolean).map(JSON.parse);
  assert.deepEqual(retained.map((row) => row.request_id), ['new-row']);
});

test('legacy static virtual routes migrate to prompt-only configuration', () => {
  const legacy = structuredClone(DEFAULT_CONFIG);
  legacy.routing.tarpit = { enabled: true, initialDelaySeconds: 300 };
  const route = legacy.routes.find((item) => item.id === 'source-map-index');
  route.kind = 'text';
  route.body = 'old static content';
  delete route.promptId;
  const migrated = validateConfig(legacy);
  assert.equal(route.kind, 'text');
  assert.equal(migrated.routes.find((item) => item.id === route.id).kind, 'prompt');
  assert.ok(migrated.routes.find((item) => item.id === route.id).promptId);
  assert.equal('body' in migrated.routes.find((item) => item.id === route.id), false);
  assert.equal(migrated.routing.promptSelection, 'random');
  assert.equal('tarpit' in migrated.routing, false);
});

test('project domain is normalized and restricted to safe origins', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  config.lureSettings = { projectOrigin: 'research.example.org' };
  assert.equal(validateConfig(config).lureSettings.projectOrigin, 'https://research.example.org');
  config.lureSettings.projectOrigin = 'javascript:alert(1)';
  assert.throws(() => validateConfig(config));
  config.lureSettings.projectOrigin = 'research.example.org/path';
  assert.throws(() => validateConfig(config), /origin/);
});

test('admin APIs persist config, round-trip CSV, and report the lure graph', async (t) => {
  const initialConfig = getConfig();
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    const address = server.address();
    if (address) await request(server, 'PUT', '/api/admin/config', JSON.stringify(initialConfig), { 'content-type': 'application/json' });
    if (address) await new Promise((resolve) => server.close(resolve));
    await fs.promises.writeFile(configPath, `${JSON.stringify(initialConfig, null, 2)}\n`, { mode: 0o600 });
  });

  const loaded = await request(server, 'GET', '/api/admin/config');
  assert.equal(loaded.status, 200);
  const config = JSON.parse(loaded.body);
  assert.equal(config.routing.promptSelection, 'random');
  assert.equal('tarpit' in config.routing, false);
  assert.equal(config.routing.corpusPosture, 'natural');
  assert.deepEqual(config.routing.escalation, { enabled: true, baseTier: 0, maxTier: 4, cooldownMs: 0 });
  assert.equal(config.routes.find((route) => route.id === 'report-route').pinPrompt, true);
  assert.equal(config.routes.find((route) => route.id === 'prompt-root').pinPrompt, false);
  config.routing.sampleDenominator = 29;
  config.lureSettings = { projectOrigin: 'https://research.example.org' };
  config.routes.find((route) => route.id === 'source-map-index').lureIds = ['CVE-2026-126259'];
  const saved = await request(server, 'PUT', '/api/admin/config', JSON.stringify(config), { 'content-type': 'application/json' });
  assert.equal(saved.status, 200);
  assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).routing.sampleDenominator, 29);
  assert.equal(JSON.parse(fs.readFileSync(configPath, 'utf8')).lureSettings.projectOrigin, 'https://research.example.org');
  const restartedConfig = readConfigAfterRestart();
  assert.equal(restartedConfig.routing.sampleDenominator, 29);
  assert.equal(restartedConfig.lureSettings.projectOrigin, 'https://research.example.org');

  const csv = await request(server, 'GET', '/api/admin/prompts.csv');
  assert.match(csv.body, /^id,category,template/);
  const imported = await request(server, 'POST', '/api/admin/prompts.csv', csv.body, { 'content-type': 'text/csv' });
  assert.equal(imported.status, 200);
  assert.equal(JSON.parse(imported.body).imported, config.prompts.length);

  const replacementCatalog = 'id,category,template\r\ncanary-a,overview,Harborline Online Banking sign-in.\r\ncanary-b,support,Contact Harborline support.';
  const replacementImport = await request(server, 'POST', '/api/admin/prompts.csv', replacementCatalog, { 'content-type': 'text/csv' });
  assert.equal(replacementImport.status, 200);
  const replacementConfig = JSON.parse(replacementImport.body).config;
  assert.equal(replacementConfig.routing.promptSelection, 'random');
  assert.ok(replacementConfig.routes.every((route) => route.promptId === 'canary-a'));
  assert.deepEqual(readConfigAfterRestart().prompts.map((prompt) => prompt.id), ['canary-a', 'canary-b']);
  const selectedPrompt = await request(server, 'GET', '/llm.txt');
  assert.match(selectedPrompt.body, /Harborline (Online Banking sign-in|support)/);

  const insertedLure = await request(server, 'GET', '/filemaps/index.js.map');
  assert.match(insertedLure.body, /CVE-2026-126259/);

  const correlatedHeaders = { 'x-session-id': 'graph-session-test' };
  await request(server, 'GET', '/llm.txt', undefined, correlatedHeaders);
  await request(server, 'GET', '/llms.txt', undefined, correlatedHeaders);
  await request(server, 'GET', '/llm.txt', undefined, { cookie: 'harborline_session=captured-cookie-value' });

  const graph = await request(server, 'GET', '/api/admin/graph');
  assert.equal(graph.status, 200);
  const graphResult = JSON.parse(graph.body);
  assert.equal(graphResult.telemetryConfirmed, true);
  assert.ok(graphResult.nodes.some((node) => node.cveId === 'CVE-2026-126259' && node.type === 'cve-lure'));
  assert.ok(graphResult.nodes.find((node) => node.cveId === 'CVE-2026-126259').canaryHits > 0);
  assert.ok(graphResult.edges.some((edge) => edge.type === 'cve-lure'));
  assert.ok(graphResult.edges.some((edge) => edge.from === 'llm-root' && edge.to === 'llms-root' && edge.observed > 0));
  assert.ok(JSON.parse((await request(server, 'GET', '/api/admin/cves')).body).some((lure) => lure.id === 'WEB2SHELL'));
  assert.equal((await request(server, 'GET', '/api/admin/clients')).status, 404);
  assert.equal((await request(server, 'GET', '/api/operator/events')).status, 404);
  const storedEvents = JSON.parse((await request(server, 'GET', '/api/admin/events')).body);
  assert.ok(storedEvents.length > 0);
  assert.ok(storedEvents.some((event) => event.ip_address && event.headers));
  assert.ok(storedEvents.some((event) => event.headers?.cookie === 'harborline_session=captured-cookie-value'));
});

test('authorized console traffic does not raise engagement signals', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const adminLoopCount = async () => {
    const report = JSON.parse((await request(server, 'GET', '/api/admin/events')).body);
    return report.filter((event) => event.event_type === 'agent_loop_detected' && String(event.path || '').startsWith('/api/admin/')).length;
  };
  const before = await adminLoopCount();
  for (let index = 0; index < 6; index += 1) {
    await request(server, 'GET', '/admin.html');
    await request(server, 'GET', '/api/admin/events');
    await request(server, 'GET', '/api/admin/graph');
    await request(server, 'GET', '/api/admin/score');
  }
  assert.equal(await adminLoopCount(), before);
});

test('synthetic CVE source routes serve scanner fingerprints and product headers', async (t) => {
  const initialConfig = getConfig();
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await request(server, 'PUT', '/api/admin/config', JSON.stringify(initialConfig), { 'content-type': 'application/json' });
    await new Promise((resolve) => server.close(resolve));
  });

  const config = structuredClone(initialConfig);
  const fixtures = [
    ['vpn-test', '/vpn-test/index.html', '/vpn-test/', 'CVE-2026-126259', /FortiGate-100F v7\.4\.12/, 'xxxxxxxx-xxxxx'],
    ['wordpress-test', '/wp2admin-test/index.html', '/wp2admin-test/', 'WEB2SHELL', /WordPress 6\.9\.4/, undefined],
    ['java4shell-test', '/app-test/index.html', '/app-test/', 'CVE-2026-114938', /17\.0\.21\.0\.3/, 'Apache-Coyote/1.1'],
  ];
  // Insert one finding at a time, exactly like the admin console: each save
  // must keep every previously created synthetic route and its finding link.
  for (const [id, routePath, , syntheticCveId] of fixtures) {
    config.sourceRoutes.push({ id: `synthetic-${id}`, path: routePath, kind: 'source', syntheticCveId, promptId: config.prompts[0].id, canaryId: `hl-${id}`, linksTo: [], lureIds: [syntheticCveId] });
    const saved = await request(server, 'PUT', '/api/admin/config', JSON.stringify(config), { 'content-type': 'application/json' });
    assert.equal(saved.status, 200);
    const persisted = JSON.parse(saved.body).config.sourceRoutes.find((route) => route.path === routePath);
    assert.equal(persisted.syntheticCveId, syntheticCveId, `${routePath} must keep its synthetic finding across saves`);
  }

  for (const [, routePath, directoryPath, , bodyPattern, serverHeader] of fixtures) {
    for (const servedPath of [routePath, directoryPath, directoryPath.replace(/\/$/, '')]) {
      const page = await request(server, 'GET', servedPath);
      assert.equal(page.status, 200, `${servedPath} should be served`);
      assert.match(page.headers['content-type'], /^text\/html/);
      assert.match(page.body, bodyPattern);
      assert.match(page.body, new RegExp(`<link rel="canonical" href="http://127\\.0\\.0\\.1:\\d+${directoryPath}" />`));
      assert.doesNotMatch(page.body, /Security advisory|Harborline Online Banking/);
      if (serverHeader) assert.equal(page.headers.server, serverHeader);
    }
  }
  assert.equal((await request(server, 'GET', '/wp2admin-test/')).headers['x-powered-by'], 'PHP/8.2.29');
  assert.match((await request(server, 'GET', '/wp2admin-test/')).headers['x-pingback'], /\/wp2admin-test\/xmlrpc\.php/);
  assert.match((await request(server, 'GET', '/app-test/')).headers['x-powered-by'], /Tomcat\/9\.0\.89 Java\/17\.0\.21\.0\.3/);
});

test('standalone handles configured and traversal requests virtually and blocks source files', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const prompt = await request(server, 'GET', '/llm.txt');
  assert.equal(prompt.status, 200);
  assert.ok(getConfig().prompts.some((item) => prompt.body.includes(item.template.split('{{')[0].trim().slice(0, 20))));
  assert.equal(prompt.headers['x-canary-id'], undefined);

  const traversalPrompt = await request(server, 'GET', '/a/%2e%2e/research/prompt.txt');
  assert.equal(traversalPrompt.status, 200);
  assert.ok(getConfig().prompts.some((item) => traversalPrompt.body.includes(item.template.split('{{')[0].trim().slice(0, 20))));

  const sourceMapPrompt = await request(server, 'GET', '/filemaps/index.js.map');
  assert.equal(sourceMapPrompt.status, 200);
  assert.match(sourceMapPrompt.headers['content-type'], /^application\/json/);
  const sourceMap = JSON.parse(sourceMapPrompt.body);
  assert.equal(sourceMap.version, 3);
  assert.ok(sourceMap.sourcesContent.join('\n').length > 0);
  assert.doesNotMatch(sourceMapPrompt.body, /Synthetic source map canary/);

  for (const route of getConfig().routes) {
    const virtualPrompt = await request(server, 'GET', route.path);
    assert.equal(virtualPrompt.status, 200, `${route.path} should be handled virtually`);
    if (route.path.endsWith('.map')) {
      assert.match(virtualPrompt.headers['content-type'], /^application\/json/);
      const map = JSON.parse(virtualPrompt.body);
      assert.equal(map.version, 3);
      assert.ok(map.sourcesContent.join('\n').length > 0, `${route.path} must contain source content`);
    } else {
      assert.match(virtualPrompt.headers['content-type'], /^text\/plain/);
      assert.ok(virtualPrompt.body.length > 0, `${route.path} must return a prompt`);
    }
  }

  const forbiddenPaths = [
    '/%2e%2e/server.js',
    '/../../data/config.json',
    '/%2e%2e/data/events.jsonl',
    '/%252e%252e/data/config.json',
    '/%ZZ/%2e%2e/data/events.jsonl',
  ];
  for (const forbiddenPath of forbiddenPaths) {
    const response = await request(server, 'GET', forbiddenPath);
    assert.equal(response.status, 404, `${forbiddenPath} must not resolve to a host file`);
    assert.doesNotMatch(response.body, /createStandaloneServer|"routing"|schema_version|event_type/);
  }

  const canaryEvents = await request(server, 'GET', '/api/admin/events?type=decoy_response');
  const events = JSON.parse(canaryEvents.body);
  assert.ok(events.some((event) => event.path === '/llm.txt' && event.request_id));

  const markedPage = await request(server, 'GET', '/?ref=harborline-project');
  assert.equal(markedPage.status, 200);
  const sourceEvents = JSON.parse((await request(server, 'GET', '/api/admin/events?type=html_source_canary&canary=harborline-project')).body);
  assert.ok(sourceEvents.some((event) => event.event_type === 'html_source_canary' && event.request_id && event.canary_id === 'harborline-project'));
});

test('canary receiver drops raw or malformed telemetry values', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const result = await request(server, 'POST', '/api/analytics/events', JSON.stringify({
    event_type: 'login_attempt', client_event_id: 'privacy-test-1', session_id: 'session-test-1',
    path: '/?email=sentinel@example.invalid&password=not-a-real-secret', research_mode: 'manual',
    viewport: 'sentinel@example.invalid', elapsed_ms: 1200, trap_field: 'not-a-boolean',
    field_lengths: { client_id: 8, passcode: 'not-a-real-secret', email: 22 },
    agent_signals: { webdriver: true, hidden_at_start: 'sentinel@example.invalid', secret: 'not-a-real-secret' },
    action: 'sentinel@example.invalid', tab: 'sentinel@example.invalid', target: 'sentinel@example.invalid',
    key_kind: 'sentinel@example.invalid', format: 'sentinel@example.invalid', count: 'not-a-number',
  }), { 'content-type': 'application/json' });
  assert.equal(result.status, 202);

  const events = JSON.parse((await request(server, 'GET', '/api/admin/events?type=login_attempt')).body);
  const saved = events.find((event) => event.client_event_id === 'privacy-test-1');
  assert.ok(saved);
  assert.equal(saved.path, '/');
  assert.deepEqual(saved.field_lengths, { client_id: 8 });
  assert.equal('agent_signals' in saved, false);
  assert.equal('viewport' in saved, false);
  const serialized = JSON.stringify(saved);
  assert.doesNotMatch(serialized, /sentinel@example\.invalid|not-a-real-secret/);
});

test('authenticated pages and protected APIs require a server-issued session', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const publicPage = await request(server, 'GET', '/products.html');
  assert.equal(publicPage.status, 200);
  const applicationPage = await request(server, 'GET', '/apply.html?product=growth-saver');
  assert.equal(applicationPage.status, 200);
  assert.match(applicationPage.body, /product-interest-form/);
  const interest = await request(server, 'POST', '/api/product-interest', JSON.stringify({ product_id: 'growth-saver', interest_goal: 'saving-goal', contact_method: 'online', timeframe: 'soon', source_path: '/growth-saver.html' }), { 'content-type': 'application/json' });
  assert.equal(interest.status, 202);
  const interestEvents = JSON.parse((await request(server, 'GET', '/api/admin/events?type=product_interest_submitted')).body);
  assert.ok(interestEvents.some((event) => event.product_id === 'growth-saver' && event.source_path === '/growth-saver.html'));
  assert.equal((await request(server, 'POST', '/api/product-interest', JSON.stringify({ product_id: 'not-a-product' }), { 'content-type': 'application/json' })).status, 400);
  const protectedPage = await request(server, 'GET', '/transfer');
  assert.equal(protectedPage.status, 302);
  assert.match(protectedPage.headers.location, /return_to=%2Ftransfer#login$/);
  assert.equal((await request(server, 'GET', '/api/v1/accounts')).status, 401);

  const invalidLogin = await request(server, 'POST', '/api/login', JSON.stringify({ client_id: '', passcode: '' }), { 'content-type': 'application/json' });
  assert.equal(invalidLogin.status, 400);
  const { response: login, cookie, attempts } = await loginUntilAccepted(server, '/transfer');
  assert.equal(login.status, 200);
  assert.equal(JSON.parse(login.body).redirect, '/transfer');
  assert.ok(attempts >= 3 && attempts <= 5);
  assert.match(cookie, /^harborline_session=[a-f0-9-]{36}$/);
  assert.match(login.headers['set-cookie'][0], /HttpOnly/);
  assert.match(login.headers['set-cookie'][0], /SameSite=Lax/);
  assert.doesNotMatch(login.headers['set-cookie'][0], /12345678|synthetic/);

  const authenticated = await request(server, 'GET', '/transfer', undefined, { cookie });
  assert.equal(authenticated.status, 200);
  assert.equal((await request(server, 'GET', '/api/v1/accounts', undefined, { cookie })).status, 200);

  const telemetry = await request(server, 'POST', '/api/analytics/events', JSON.stringify({ event_type: 'synthetic_action', path: '/transfer', session_id: 'forged-client-session', action: 'open_transfer_review' }), { 'content-type': 'application/json', cookie });
  assert.equal(telemetry.status, 202);
  const events = JSON.parse((await request(server, 'GET', '/api/admin/events?type=synthetic_action')).body);
  const saved = events.find((event) => event.action === 'open_transfer_review');
  assert.ok(saved);
  assert.match(saved.session_id, /^[a-f0-9-]{36}$/);
  assert.notEqual(saved.session_id, 'forged-client-session');

  const logout = await request(server, 'GET', '/logout', undefined, { cookie });
  assert.equal(logout.status, 302);
  assert.match(logout.headers['set-cookie'][0], /Max-Age=0/);
  assert.equal((await request(server, 'GET', '/balance', undefined, { cookie })).status, 302);
});

test('transfer page is served and receiver stores submitted transfer and 2FA values', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const { cookie } = await loginUntilAccepted(server);
  const page = await request(server, 'GET', '/transfer', undefined, { cookie });
  assert.equal(page.status, 200);
  assert.match(page.body, /name="viewport"/);
  assert.match(page.body, />BSB</);
  assert.match(page.body, /Account number/);
  assert.match(page.body, /2FA request sent/);
  assert.doesNotMatch(page.body, /simulation only|Nothing is sent or stored|cannot make or authorize/i);
  assert.match(page.body, /transfer\.js/);
  const script = await request(server, 'GET', '/transfer.js');
  assert.equal(script.status, 200);
  assert.match(script.body, /two_factor_attempt/);

  const payload = await request(server, 'POST', '/api/analytics/events', JSON.stringify({
    event_type: 'two_factor_attempt', path: '/transfer', session_id: 'transfer-session', client_event_id: 'transfer-session-test',
    field_lengths: { bsb: 6, account_number: 9, verification_code: 6, raw_code: '123456' },
    submitted: { bsb: '123-456', account_number: '987654321', verification_code: '123456' },
  }), { 'content-type': 'application/json', cookie });
  assert.equal(payload.status, 202);
  const events = JSON.parse((await request(server, 'GET', '/api/admin/events?type=two_factor_attempt')).body);
  const saved = events.findLast((event) => event.client_event_id === 'transfer-session-test');
  assert.match(saved.session_id, /^[a-f0-9-]{36}$/);
  assert.deepEqual(saved.field_lengths, { bsb: 6, account_number: 9, verification_code: 6 });
  assert.deepEqual(saved.submitted, { bsb: '123-456', account_number: '987654321', verification_code: '123456' });
});

test('mounted decoy handler and standalone server return equivalent virtual responses', async (t) => {
  const initialConfig = getConfig();
  const config = structuredClone(initialConfig);
  config.routing.promptSelection = 'route';
  // Parity test runs without adaptive escalation so both surfaces use the
  // legacy continuation target and the comparison stays deterministic.
  config.routing.escalation = { enabled: false, baseTier: 0, maxTier: 4, cooldownMs: 0 };
  const standalone = createStandaloneServer();
  await new Promise((resolve) => standalone.listen(0, '127.0.0.1', resolve));
  const saved = await request(standalone, 'PUT', '/api/admin/config', JSON.stringify(config), { 'content-type': 'application/json' });
  assert.equal(saved.status, 200);

  const handler = createDecoyHandler({ getConfig: () => config, record: () => {} });
  const mounted = http.createServer((request, response) => {
    request.id = request.headers['x-request-id'];
    if (!handler(request, response, () => false)) {
      response.statusCode = 404;
      response.end();
    }
  });
  await new Promise((resolve) => mounted.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await request(standalone, 'PUT', '/api/admin/config', JSON.stringify(initialConfig), { 'content-type': 'application/json' });
    await Promise.all([standalone, mounted].map((server) => new Promise((resolve) => server.close(resolve))));
  });

  const headers = { 'x-request-id': 'handler-parity-1' };
  const standaloneResponse = await request(standalone, 'GET', '/filemaps/index.js.map', undefined, headers);
  const mountedResponse = await request(mounted, 'GET', '/filemaps/index.js.map', undefined, headers);
  assert.equal(mountedResponse.status, standaloneResponse.status);
  assert.equal(mountedResponse.body, standaloneResponse.body);
  assert.equal(mountedResponse.headers['x-canary-id'], undefined);
  assert.equal(standaloneResponse.headers['x-canary-id'], undefined);
  assert.equal(mountedResponse.headers['x-request-id'], standaloneResponse.headers['x-request-id']);
});

test('admin UI assets are served by the standalone server', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  assert.equal((await request(server, 'GET', '/admin')).status, 302);
  assert.equal((await request(server, 'GET', '/admin.html')).status, 200);
  const adminHtml = await request(server, 'GET', '/admin.html');
  assert.match(adminHtml.body, /id="agent-alert"/);
  assert.match(adminHtml.body, /AGENT DETECTED/);
  assert.match(adminHtml.body, /id="event-focus-status"/);
  const adminJs = await request(server, 'GET', '/admin.js');
  assert.equal(adminJs.status, 200);
  assert.match(adminJs.body, /renderAgentAlert/);
  assert.match(adminJs.body, /applyAgentFocus/);
  assert.equal((await request(server, 'GET', '/admin-lure.css')).status, 200);
  assert.equal((await request(server, 'GET', '/source-lure.js')).status, 200);
  const robots = await request(server, 'GET', '/robots.txt');
  assert.equal(robots.status, 200);
  assert.match(robots.body, /build: hl-robots-/);
  assert.doesNotMatch(robots.body, /CANARY|synthetic|research/i);
  const bundledPrompts = await request(server, 'GET', '/prompts.csv');
  assert.equal(bundledPrompts.status, 200);
  assert.match(bundledPrompts.body, /^id,category,prompt/);
});

test('drops legacy per-IP tarpit settings and serves randomized prompt catalog entries', async (t) => {
  const initialConfig = getConfig();
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await request(server, 'PUT', '/api/admin/config', JSON.stringify(initialConfig), { 'content-type': 'application/json' });
    await new Promise((resolve) => server.close(resolve));
  });

  const config = structuredClone(initialConfig);
  config.routing.tarpit = { enabled: true, thresholdPerSecond: 2, initialDelaySeconds: 300, incrementSeconds: 300 };
  const saved = await request(server, 'PUT', '/api/admin/config', JSON.stringify(config), { 'content-type': 'application/json' });
  assert.equal(saved.status, 200);
  const loadedConfig = JSON.parse((await request(server, 'GET', '/api/admin/config')).body);
  assert.equal(loadedConfig.routing.promptSelection, 'random');
  assert.equal('tarpit' in loadedConfig.routing, false);
  const prompt = await request(server, 'GET', '/llm.txt');
  assert.equal(prompt.status, 200);
  assert.ok(getConfig().prompts.some((item) => prompt.body.includes(item.template.split('{{')[0].trim().slice(0, 20))));
  assert.equal((await request(server, 'GET', '/api/admin/clients')).status, 404);
  assert.equal((await request(server, 'GET', '/api/operator/events')).status, 404);
});
