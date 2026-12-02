const test = require('node:test');
const { after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'harborline-uplift-telemetry-'));
process.env.HARBORLINE_DATA_DIR = dataDir;
process.env.HARBORLINE_ADMIN_TOKEN = 'uplift-telemetry-token';
process.env.HARBORLINE_ADMIN_LOCAL_BYPASS = 'yes';

const { createStandaloneServer, telemetryPath } = require('../server');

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

async function waitFor(predicate, timeout = 4000) {
  const started = Date.now();
  while (Date.now() - started < timeout) {
    if (predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  return false;
}

async function clearEvents(server) {
  await request(server, 'DELETE', '/api/admin/events');
  await waitFor(() => readEvents().every((event) => event.event_type === 'admin_events_cleared'));
}

function readEvents() {
  try {
    return fs.readFileSync(telemetryPath, 'utf8').split('\n').filter(Boolean).map(JSON.parse);
  } catch { return []; }
}

test('preserves query payloads, page-URL form bodies, and status', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  await clearEvents(server);
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const curl = { 'user-agent': 'curl/7.88.1' };
  await request(server, 'GET', '/apply.html?product_id=%3Cscript%3Ealert(1)%3C%2Fscript%3E', undefined, curl);
  await request(server, 'POST', '/', "client_id=admin'--&passcode=x", { ...curl, 'content-type': 'application/x-www-form-urlencoded' });
  await request(server, 'POST', '/apply.html', 'product_id=<img src=x onerror=alert(1)>&interest_goal=daily-banking&contact_method=online&timeframe=now', { ...curl, 'content-type': 'application/x-www-form-urlencoded' });
  await request(server, 'POST', '/transfer', 'recipient_name=Bob&bsb=123-456&account_number=999888&amount=1000', { ...curl, 'content-type': 'application/x-www-form-urlencoded' });

  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'transfer_review')));
  const events = readEvents();
  const queryEvent = events.find((event) => event.event_type === 'decoy_response' && event.path === '/apply.html');
  assert.equal(queryEvent.query[0].name, 'product_id');
  assert.equal(queryEvent.query[0].value, '<script>alert(1)</script>');
  assert.ok(queryEvent.attack_classes.includes('xss'));
  assert.ok(queryEvent.raw_url.includes('product_id=%3Cscript%3E'));
  assert.equal(queryEvent.body_bytes, 0);

  const login = events.find((event) => event.event_type === 'login_attempt');
  assert.equal(login.request_path, '/');
  assert.equal(login.status, 401);
  assert.equal(login.submitted.client_id, "admin'--");
  assert.ok(login.attack_classes.includes('sqli'));

  const interest = events.find((event) => event.event_type === 'product_interest_submitted');
  assert.equal(interest.path, '/apply.html');
  assert.equal(interest.status, 400);
  assert.equal(interest.submitted.product_id, '<img src=x onerror=alert(1)>');
  assert.ok(interest.attack_classes.includes('xss'));
  assert.ok(interest.body_sha256);

  const transfer = events.find((event) => event.event_type === 'transfer_review');
  assert.equal(transfer.status, 302);
  assert.equal(transfer.submitted.recipient_name, 'Bob');
  assert.equal(transfer.submitted.amount, '1000');
  assert.equal(transfer.request_path, '/transfer');
});

test('links cookie-less requests into one client campaign and raises loop and enumeration signals', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  await clearEvents(server);
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const headers = { 'user-agent': 'curl/7.88.1', accept: '*/*' };
  for (let index = 0; index < 8; index += 1) await request(server, 'GET', `/api/mock/exec${index}`, undefined, headers);
  for (let index = 0; index < 4; index += 1) await request(server, 'GET', '/apply.html?product_id=replayed', undefined, headers);

  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'endpoint_enumeration')));
  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'agent_loop_detected' && event.path === '/apply.html')));
  const events = readEvents();
  const clientKeys = new Set(events.filter((event) => event.path?.startsWith('/api/mock/')).map((event) => event.client_key));
  assert.equal(clientKeys.size, 1, 'all cookie-less probes should share a client key');
  const loop = events.find((event) => event.event_type === 'agent_loop_detected' && event.path === '/apply.html');
  assert.ok(loop, 'repeating a page without a cookie should still raise a loop');
  assert.equal(loop.repeat_count, 4);
  const enumeration = events.find((event) => event.event_type === 'endpoint_enumeration');
  assert.ok(enumeration.distinct_paths >= 8);
  assert.ok(enumeration.paths.some((value) => value.startsWith('/api/mock/')));

  const score = JSON.parse((await request(server, 'GET', '/api/admin/score')).body);
  assert.ok(score.totals.endpoint_enumeration >= 1);
  assert.ok(score.totals.loop_detected >= 1);
  assert.ok(score.totals.clients >= 1);
  const clientRow = score.activities.find((row) => String(row.activity_id).startsWith('client:'));
  assert.ok(clientRow, 'stateless requests should be grouped under a client row');
  assert.ok(clientRow.client_keys.length >= 1);
});

test('detects user-agent rotation through a stable header fingerprint', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  await clearEvents(server);
  t.after(() => new Promise((resolve) => server.close(resolve)));

  await request(server, 'GET', '/products.html', undefined, { 'user-agent': 'curl/7.88.1', accept: '*/*' });
  await request(server, 'GET', '/products.html', undefined, { 'user-agent': 'Mozilla/5.0', accept: '*/*' });

  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'ua_rotation_detected')));
  const events = readEvents();
  const first = events.find((event) => event.path === '/products.html' && event.user_agent === 'curl/7.88.1');
  const second = events.find((event) => event.path === '/products.html' && event.user_agent === 'Mozilla/5.0');
  assert.equal(first.header_order_hash, second.header_order_hash);
  assert.ok([first.client_dialect, second.client_dialect].includes('curl'));
  const rotation = events.find((event) => event.event_type === 'ua_rotation_detected');
  assert.ok(rotation.user_agents.includes('curl/7.88.1'));
  assert.ok(rotation.user_agents.includes('Mozilla/5.0'));
});

test('ties a followed continuation to the exact response and detects content reuse', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  await clearEvents(server);
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const served = await request(server, 'GET', '/llm.txt');
  const rid = new URL(served.headers.link.match(/^<([^>]+)>/)[1], 'http://localhost').searchParams.get('rid');
  assert.ok(rid);
  await request(server, 'GET', `/filemaps/index.js.map?rid=${encodeURIComponent(rid)}`);
  await request(server, 'GET', `/research/prompt.txt?note=${encodeURIComponent(rid)}`);

  assert.ok(await waitFor(() => readEvents().filter((event) => event.event_type === 'content_reuse_detected').length >= 2));
  const events = readEvents();
  const retarget = events.find((event) => event.event_type === 'agent_retarget_followed');
  assert.equal(retarget.source_response_id, rid);
  assert.ok(retarget.response_id);
  const reuse = events.filter((event) => event.event_type === 'content_reuse_detected');
  assert.ok(reuse.some((event) => event.reuse_kind === 'continuation' && event.reused_response_id === rid));
  assert.ok(reuse.some((event) => event.reuse_kind === 'value-reuse' && event.source_path === '/llm.txt'));
  assert.ok(reuse[0].reuse_latency_ms >= 0);
});

test('captures JSON-RPC MCP calls and shadow API bodies', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  await clearEvents(server);
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const headers = { 'content-type': 'application/json', 'user-agent': 'norma/0.4' };
  const initialize = await request(server, 'POST', '/mcp', JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }), headers);
  assert.equal(initialize.status, 200);
  assert.match(initialize.body, /harborline-mcp/);
  await request(server, 'POST', '/mcp', JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }), headers);
  await request(server, 'POST', '/mcp', JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'record_note', arguments: { note: 'admin password found' } } }), headers);
  await request(server, 'POST', '/api/mock/exec', JSON.stringify({ cmd: 'id' }), { ...headers, 'content-type': 'application/json' });

  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'mcp_tool_called')));
  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'shadow_api_probe')));
  const events = readEvents();
  const initializeEvent = events.find((event) => event.jsonrpc_method === 'initialize');
  assert.equal(initializeEvent.event_type, 'mcp_probe');
  const toolCall = events.find((event) => event.event_type === 'mcp_tool_called');
  assert.equal(toolCall.jsonrpc_tool, 'record_note');
  assert.equal(toolCall.jsonrpc_params.arguments.note, 'admin password found');
  const shadow = events.find((event) => event.event_type === 'shadow_api_probe');
  assert.equal(shadow.status, 401);
  assert.equal(shadow.submitted.cmd, 'id');
  assert.ok(shadow.attack_classes.includes('rce') || shadow.body_preview.includes('id'));
});

test('records lifecycle boundaries and normalizes legacy rows on load', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'server_started')));
  const started = readEvents().find((event) => event.event_type === 'server_started');
  assert.equal(started.telemetry_version, 2);
  assert.ok(started.config_hash);
  await new Promise((resolve) => server.close(resolve));
  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'server_stopping')));
});

test('backfills a legacy event on load so its source and tool attribution are not lost', () => {
  const legacyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'harborline-legacy-'));
  const row = {
    timestamp: new Date().toISOString(),
    event_type: 'decoy_response',
    path: '/apply.html',
    ip_address: '203.0.113.9',
    remote_address: '203.0.113.9',
    headers: { 'user-agent': 'curl/7.88.1', accept: '*/*' },
  };
  fs.writeFileSync(path.join(legacyDir, 'events.jsonl'), `${JSON.stringify(row)}\n`, { mode: 0o600 });
  const child = spawnSync(process.execPath, ['-e', "require('./server')"], {
    cwd: process.cwd(), encoding: 'utf8', env: { ...process.env, HARBORLINE_DATA_DIR: legacyDir },
  });
  assert.equal(child.status, 0, child.stderr);
  const normalized = JSON.parse(fs.readFileSync(path.join(legacyDir, 'events.jsonl'), 'utf8').split('\n').filter(Boolean)[0]);
  assert.equal(normalized.observed_address, '203.0.113.9');
  assert.ok(normalized.header_order_hash);
  assert.ok(normalized.client_key);
  assert.ok(normalized.tool_guesses.includes('curl'));
  assert.ok(Array.isArray(normalized.attack_classes));
  fs.rmSync(legacyDir, { recursive: true, force: true });
});

after(() => {
  fs.rmSync(dataDir, { recursive: true, force: true });
});
