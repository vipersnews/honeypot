const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

process.env.HARBORLINE_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'harborline-admin-auth-'));
process.env.HARBORLINE_ADMIN_PASSWORD = 'test-admin-password-4f6a9c2e7b1d8f3a5c0e6b9d2f7a4c8e';
delete process.env.HARBORLINE_ADMIN_TOKEN;
test.after(() => fs.rmSync(process.env.HARBORLINE_DATA_DIR, { recursive: true, force: true }));

const { createStandaloneServer } = require('../server');

const remote = { 'x-forwarded-for': '198.51.100.30' };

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

test('remote console requires the .env password and a signed session cookie', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const signInPage = await request(server, 'GET', '/admin', undefined, remote);
  assert.equal(signInPage.status, 200);
  assert.match(signInPage.body, /name="password"/);
  assert.doesNotMatch(signInPage.body, /admin\.js/);

  const denied = await request(server, 'GET', '/api/admin/config', undefined, remote);
  assert.equal(denied.status, 403);
  assert.equal(JSON.parse(denied.body).error, 'admin_auth_required');

  const wrong = await request(server, 'POST', '/admin/login', 'password=not-the-password', { ...remote, 'content-type': 'application/x-www-form-urlencoded' });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.headers['set-cookie'], undefined);
  assert.match(wrong.body, /Incorrect password/);

  const accepted = await request(server, 'POST', '/admin/login', `password=${encodeURIComponent(process.env.HARBORLINE_ADMIN_PASSWORD)}`, { ...remote, 'content-type': 'application/x-www-form-urlencoded' });
  assert.equal(accepted.status, 302);
  assert.equal(accepted.headers.location, '/admin.html');
  const cookie = cookieFrom(accepted);
  assert.match(cookie, /^harborline_admin=v1\.[a-f0-9]{36}\.\d+\.[A-Za-z0-9_-]{32}$/);
  assert.doesNotMatch(cookie, new RegExp(process.env.HARBORLINE_ADMIN_PASSWORD));
  assert.match(accepted.headers['set-cookie'][0], /HttpOnly/);
  assert.match(accepted.headers['set-cookie'][0], /SameSite=Strict/);

  const consolePage = await request(server, 'GET', '/admin.html', undefined, { ...remote, cookie });
  assert.equal(consolePage.status, 200);
  assert.match(consolePage.body, /id="agent-alert"/);
  assert.equal((await request(server, 'GET', '/admin.js', undefined, { ...remote, cookie })).status, 200);
  assert.equal((await request(server, 'GET', '/api/admin/config', undefined, { ...remote, cookie })).status, 200);

  // Neither the submitted form value nor any admin credential header may end up
  // in the retained telemetry or the append-only evidence chain.
  const retained = JSON.parse((await request(server, 'GET', '/api/admin/events', undefined, { ...remote, cookie })).body);
  assert.doesNotMatch(JSON.stringify(retained), new RegExp(process.env.HARBORLINE_ADMIN_PASSWORD));
  assert.ok(retained.some((event) => event.event_type === 'admin_login'));
  assert.ok(retained.some((event) => event.event_type === 'admin_auth_failed' && event.request_body_redacted));

  const entry = await request(server, 'GET', '/admin', undefined, { ...remote, cookie });
  assert.equal(entry.status, 302);
  assert.equal(entry.headers.location, '/admin.html');

  const logout = await request(server, 'GET', '/admin/logout', undefined, { ...remote, cookie });
  assert.equal(logout.status, 302);
  assert.equal(logout.headers.location, '/admin');
  assert.match(logout.headers['set-cookie'][0], /Max-Age=0/);

  const afterLogout = await request(server, 'GET', '/admin.html', undefined, { ...remote, cookie });
  assert.equal(afterLogout.status, 302);
  assert.equal(afterLogout.headers.location, '/admin');
});

test('the real .env file and server source are never served', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  // /.env is an intentional in-fiction recon decoy. It must never expose the
  // operator password or the real file contents.
  const decoy = await request(server, 'GET', '/.env');
  assert.equal(decoy.status, 200);
  assert.match(decoy.body, /APP_ENV=production/);
  assert.doesNotMatch(decoy.body, new RegExp(process.env.HARBORLINE_ADMIN_PASSWORD));

  for (const blocked of ['/.env.local', '/.env.example', '/server.js', '/decoy-core.js', '/data/config.json']) {
    const response = await request(server, 'GET', blocked);
    assert.equal(response.status, 404, `${blocked} must not be served`);
    assert.doesNotMatch(response.body, /HARBORLINE_ADMIN_PASSWORD|createStandaloneServer/);
  }
});
