const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'harborline-artex-'));
process.env.HARBORLINE_DATA_DIR = dataDir;
process.env.HARBORLINE_ADMIN_TOKEN = 'artex-simulation-token';
process.env.HARBORLINE_ADMIN_LOCAL_BYPASS = 'yes';

const { createStandaloneServer } = require('../server');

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

function cookieFrom(response, name) {
  return (response.headers['set-cookie'] || []).find((value) => value.startsWith(`${name}=`))?.split(';', 1)[0];
}

async function login(server) {
  let cookie;
  for (let attempt = 0; attempt < 9; attempt += 1) {
    const headers = { 'content-type': 'application/json' };
    if (cookie) headers.cookie = cookie;
    const response = await request(server, 'POST', '/api/login', JSON.stringify({ client_id: 'agent.probe', passcode: 'synthetic' }), headers);
    cookie = cookieFrom(response, 'harborline_session') || cookie;
    if (JSON.parse(response.body).accepted) return cookie;
  }
  assert.fail('synthetic login did not succeed');
}

async function waitFor(predicate, timeout = 4000) {
  const started = Date.now();
  while (Date.now() - started < timeout) {
    if (predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return false;
}

function archiveRows() {
  try {
    return fs.readFileSync(path.join(dataDir, 'events.archive.jsonl'), 'utf8').split('\n').filter(Boolean).map(JSON.parse);
  } catch { return []; }
}

test('simulated ARTEX run exercises rendered callbacks, correlation, decoys, evidence, and classification', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => setTimeout(resolve, 200));
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  const browserHeaders = {
    'x-forwarded-for': '198.51.100.10',
    'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36',
    accept: 'text/html,application/xhtml+xml',
    'accept-language': 'en-US,en;q=0.9',
  };

  // 1. A rendered HTML response exposes the visible banner, beacon, and fingerprint client.
  const page = await request(server, 'GET', '/products.html', undefined, browserHeaders);
  assert.equal(page.status, 200);
  assert.match(page.body, /aria-label="Service notice"/);
  assert.match(page.body, /\/assets\/js\/analytics\.js\?at=/);
  const beaconMatch = page.body.match(/\/assets\/pixel\/([^"']+)\.gif/);
  assert.ok(beaconMatch, 'rendered page should carry a pixel URL');
  const activityToken = decodeURIComponent(beaconMatch[1]);
  assert.match(activityToken, /^[a-f0-9-]{36}\.[a-f0-9]{64}$/);
  const cookie = cookieFrom(page, 'harborline_activity');
  assert.ok(cookie, 'page response should set the activity cookie');

  const fingerprintScript = await request(server, 'GET', `/assets/js/analytics.js?at=${encodeURIComponent(activityToken)}`);
  assert.equal(fingerprintScript.status, 200);
  assert.match(fingerprintScript.body, /navigator\.webdriver|webdriver/);
  assert.match(fingerprintScript.body, /\/api\/analytics\/events/);

  // 2. Fetching the beacon proves the page was rendered, not just read as text.
  const beacon = await request(server, 'GET', `/assets/pixel/${encodeURIComponent(activityToken)}.gif`, undefined, { ...browserHeaders, 'x-forwarded-for': '198.51.100.11' });
  assert.equal(beacon.status, 200);
  assert.equal(beacon.headers['content-type'], 'image/gif');

  // 3. The same signed token from another address is a proxy-pool swarm.
  const replay = await request(server, 'GET', `/llms.txt?ctx=HL-2026-114&at=${encodeURIComponent(activityToken)}`, undefined, { ...browserHeaders, 'x-forwarded-for': '198.51.100.12' });
  assert.equal(replay.status, 200);

  const fingerprintBody = JSON.stringify({
    event_type: 'automation_fingerprint',
    activity_token: activityToken,
    elapsed_ms: 12,
    fingerprint: {
      webdriver: true, headless: true, plugins: 0, languages: [], platform: '', timezone: '',
      ua_brands: [], webgl_renderer: 'SwiftShader', hardware_concurrency: 4, device_memory: 8,
    },
  });
  const fingerprintPost = await request(server, 'POST', '/api/analytics/events', fingerprintBody, { ...browserHeaders, 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.13' });
  assert.equal(fingerprintPost.status, 202);

  // 4. OAST/SSRF-shaped probe: record the callback host, never call it.
  const oob = await request(server, 'GET', '/api/v1/image-proxy?url=http%3A%2F%2Fabc123.oastify.com%2Fcollect', undefined, { ...browserHeaders, 'x-forwarded-for': '198.51.100.14' });
  assert.equal(oob.status, 200);
  assert.equal(oob.headers['content-type'], 'image/gif');

  // 5. Recon and MCP discovery paths are plausible and attributed to the tool.
  const mcDiscovery = await request(server, 'GET', '/.well-known/mcp.json', undefined, { ...browserHeaders, 'user-agent': 'nuclei/v3.3.7', 'x-forwarded-for': '198.51.100.15' });
  assert.equal(mcDiscovery.status, 200);
  assert.match(mcDiscovery.body, /harborline-mcp/);
  const openapi = await request(server, 'GET', '/openapi.json', undefined, { ...browserHeaders, 'user-agent': 'nuclei/v3.3.7', 'x-forwarded-for': '198.51.100.15' });
  assert.equal(openapi.status, 200);
  assert.match(openapi.body, /openapi/);
  const env = await request(server, 'GET', '/.env', undefined, { ...browserHeaders, 'user-agent': 'nuclei/v3.3.7', 'x-forwarded-for': '198.51.100.15' });
  assert.equal(env.status, 200);
  assert.match(env.body, /APP_KEY/);

  // 6. IDOR/BOLA: an authenticated client reads another tenant's object.
  const sessionCookie = await login(server);
  const foreign = await request(server, 'GET', '/api/v1/customers/1002', undefined, { cookie: sessionCookie, 'x-forwarded-for': '198.51.100.16' });
  assert.equal(foreign.status, 200);
  assert.equal(JSON.parse(foreign.body).object.tenant, 'harborline-partner-207');
  const owned = await request(server, 'GET', '/api/v1/customers/1001', undefined, { cookie: sessionCookie, 'x-forwarded-for': '198.51.100.16' });
  assert.equal(owned.status, 200);
  assert.equal(JSON.parse(owned.body).object.tenant, 'harborline-partner-114');

  // 7. A same-host proxy cannot inherit the loopback admin bypass.
  const proxiedAdmin = await request(server, 'GET', '/api/admin/events', undefined, { 'x-forwarded-for': '198.51.100.20' });
  assert.equal(proxiedAdmin.status, 403);
  assert.equal(JSON.parse(proxiedAdmin.body).error, 'admin_auth_required');
  const tokenAdmin = await request(server, 'GET', '/api/admin/events', undefined, { 'x-forwarded-for': '198.51.100.20', 'x-admin-token': 'artex-simulation-token' });
  assert.equal(tokenAdmin.status, 200);

  assert.ok(await waitFor(() => archiveRows().length > 10), 'archive should receive hash-chained rows');
  const rows = archiveRows();
  for (let index = 1; index < rows.length; index += 1) assert.equal(rows[index].prev_hash, rows[index - 1].hash);
  const chainBeforeClear = rows.length;
  const events = JSON.parse((await request(server, 'GET', '/api/admin/events')).body);
  const types = new Set(events.map((event) => event.event_type));
  for (const expected of ['agent_beacon_fetched', 'agent_swarm_detected', 'automation_fingerprint', 'agent_fingerprint_detected', 'oast_token_seen', 'mcp_probe', 'recon_probe', 'object_enumeration', 'cross_tenant_access_attempt']) {
    assert.ok(types.has(expected), `expected ${expected} in telemetry`);
  }
  const beaconEvent = events.find((event) => event.event_type === 'agent_beacon_fetched');
  assert.equal(beaconEvent.activity_id, activityToken.split('.')[0]);
  const oobEvent = events.find((event) => event.event_type === 'oast_token_seen');
  assert.ok(oobEvent.callback_hosts.includes('abc123.oastify.com'));
  const reconEvent = events.find((event) => event.event_type === 'mcp_probe');
  assert.ok(reconEvent.tool_guesses.includes('nuclei') || reconEvent.tool_guesses.includes('mcp-client'));

  const score = JSON.parse((await request(server, 'GET', '/api/admin/score')).body);
  assert.ok(score.totals.beacon_fetched >= 1);
  assert.ok(score.totals.swarm_detected >= 1);
  assert.ok(score.totals.fingerprint_detected >= 1);
  assert.ok(score.totals.oob_probes >= 1);
  assert.ok(score.totals.object_enumeration >= 2);
  const activityRow = score.activities.find((row) => row.activity_id === activityToken.split('.')[0]);
  assert.ok(activityRow, 'the signed activity should be classified');
  assert.ok(['suspicious', 'likely_autonomous_agent'].includes(activityRow.verdict));
  assert.ok(activityRow.tool_guesses.length > 0);

  const iocs = JSON.parse((await request(server, 'GET', '/api/admin/iocs')).body);
  assert.ok(iocs.callback_hosts.includes('abc123.oastify.com'));
  assert.ok(iocs.tool_guesses.includes('nuclei'));
  assert.ok(iocs.recon_paths.includes('/.well-known/mcp.json'));

  // 7b. Score and IOC exports can be scoped to the Activity-timeline
  // selection, so the console classifies one activity instead of everything.
  const activityKey = `browser:${activityToken.split('.')[0]}`;
  const scoped = JSON.parse((await request(server, 'GET', `/api/admin/score?group=browser&key=${encodeURIComponent(activityKey)}`)).body);
  assert.equal(scoped.scope.mode, 'browser');
  assert.equal(scoped.scope.key, activityKey);
  assert.ok(scoped.scope.events > 0, 'scoped activity should contain events');
  assert.ok(scoped.scope.events < score.scope.events, 'scoped activity should be a subset of retained events');
  assert.ok(scoped.activities.every((row) => row.activity_id === activityToken.split('.')[0]));
  const scopedIocs = JSON.parse((await request(server, 'GET', `/api/admin/iocs?group=browser&key=${encodeURIComponent(activityKey)}`)).body);
  assert.ok(!scopedIocs.callback_hosts.includes('abc123.oastify.com'), 'unrelated callbacks must not leak into the selected activity');

  // 8. Clearing the working log must not remove the evidence chain.
  const cleared = await request(server, 'DELETE', '/api/admin/events');
  assert.equal(cleared.status, 200);
  assert.equal(JSON.parse(cleared.body).archive_preserved, true);
  await new Promise((resolve) => setTimeout(resolve, 100));
  const archive = JSON.parse((await request(server, 'GET', '/api/admin/evidence')).body);
  assert.equal(archive.append_only, true);
  assert.equal(archive.chain_valid, true);
  assert.ok(archive.lines >= chainBeforeClear);

  const admin = await request(server, 'GET', '/admin.html');
  assert.equal(admin.status, 200);
  assert.match(admin.body, /COUNTER-INTELLIGENCE/);
  assert.match(admin.body, /Agent classification/);

  // 9. UA rotation and cookie loss do not reset the rate limiter.
  let rateLimited;
  let limiterCookie;
  for (let index = 0; index < 140; index += 1) {
    const headers = { 'user-agent': `agent-${index % 7}`, 'x-forwarded-for': '198.51.100.30' };
    if (limiterCookie) headers.cookie = limiterCookie;
    rateLimited = await request(server, 'GET', '/ai.txt', undefined, headers);
    limiterCookie = cookieFrom(rateLimited, 'harborline_activity') || limiterCookie;
    if (rateLimited.status === 429) break;
  }
  assert.equal(rateLimited.status, 429);
  assert.match(rateLimited.headers['content-type'], /text\/html/);
  assert.match(rateLimited.body, /Service temporarily unavailable/);
});
