const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

process.env.HARBORLINE_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'harborline-admin-bypass-'));
process.env.HARBORLINE_ADMIN_PASSWORD = 'local-bypass-disabled-password-8e1a4c7f2b9d6e3a5c0f8b1d4e7a2c9f';
process.env.HARBORLINE_ADMIN_LOCAL_BYPASS = 'no';
delete process.env.HARBORLINE_ADMIN_TOKEN;
test.after(() => fs.rmSync(process.env.HARBORLINE_DATA_DIR, { recursive: true, force: true }));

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

test('HARBORLINE_ADMIN_LOCAL_BYPASS=no protects loopback requests too', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const signInPage = await request(server, 'GET', '/admin');
  assert.equal(signInPage.status, 200);
  assert.match(signInPage.body, /A password is required for every request, including loopback/);
  assert.equal((await request(server, 'GET', '/api/admin/config')).status, 403);
  assert.equal((await request(server, 'GET', '/admin.html')).status, 302);

  const accepted = await request(server, 'POST', '/admin/login', `password=${encodeURIComponent(process.env.HARBORLINE_ADMIN_PASSWORD)}`, { 'content-type': 'application/x-www-form-urlencoded' });
  assert.equal(accepted.status, 302);
  const cookie = accepted.headers['set-cookie'][0].split(';', 1)[0];
  assert.equal((await request(server, 'GET', '/api/admin/config', undefined, { cookie })).status, 200);
  assert.equal((await request(server, 'GET', '/admin', undefined, { cookie })).status, 302);
});
