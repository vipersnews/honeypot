const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

process.env.HARBORLINE_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'harborline-clear-stats-'));
process.env.HARBORLINE_ADMIN_TOKEN = 'clear-stats-token';
process.env.HARBORLINE_ADMIN_LOCAL_BYPASS = 'yes';
test.after(() => fs.rmSync(process.env.HARBORLINE_DATA_DIR, { recursive: true, force: true }));

const { createStandaloneServer } = require('../server');

function request(server, method, pathname, headers = {}) {
  const address = server.address();
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port: address.port, method, path: pathname, headers }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end();
  });
}

function activityCookie(response) {
  return response.headers['set-cookie']?.find((value) => value.startsWith('harborline_activity='))?.split(';', 1)[0] || '';
}

async function startServer(t) {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return server;
}

test('authorized console traffic is not throttled by target traffic', async (t) => {
  const server = await startServer(t);
  const first = await request(server, 'GET', '/');
  const headers = { cookie: activityCookie(first), 'x-admin-token': 'clear-stats-token' };

  // This is more than the 120/minute per-path limit. Before the exemption the
  // console would start returning 429s and an operator's clear would fail.
  let last;
  for (let index = 0; index < 130; index += 1) last = await request(server, 'GET', '/api/admin/events', headers);
  assert.equal(last.status, 200);

  const cleared = await request(server, 'DELETE', '/api/admin/events', headers);
  assert.equal(cleared.status, 200);
  assert.equal(JSON.parse(cleared.body).archive_preserved, true);
});

test('clearing stats drops history-derived signals so new activity starts clean', async (t) => {
  const server = await startServer(t);
  await request(server, 'DELETE', '/api/admin/events', { 'x-admin-token': 'clear-stats-token' });

  const base = { 'x-forwarded-for': '198.51.100.77', accept: '*/*', 'accept-language': 'en' };
  await request(server, 'GET', '/products', { ...base, 'user-agent': 'agent-one/1.0' });
  await request(server, 'DELETE', '/api/admin/events', { 'x-admin-token': 'clear-stats-token' });

  // Same client fingerprint, different UA. The pre-clear profile must not turn
  // this single new request into a UA-rotation signal.
  await request(server, 'GET', '/products', { ...base, 'user-agent': 'agent-two/2.0' });

  const events = JSON.parse((await request(server, 'GET', '/api/admin/events', { 'x-admin-token': 'clear-stats-token' })).body);
  assert.equal(events.some((event) => event.event_type === 'ua_rotation_detected'), false);
  const score = JSON.parse((await request(server, 'GET', '/api/admin/score', { 'x-admin-token': 'clear-stats-token' })).body);
  assert.equal(score.totals.ua_rotation, 0);
});
