const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'harborline-lure-'));
process.env.HARBORLINE_DATA_DIR = dataDir;
process.env.HARBORLINE_ADMIN_TOKEN = 'lure-escalation-token';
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

function decodeToken(token) {
  return JSON.parse(Buffer.from(String(token).split('.')[0], 'base64url').toString('utf8'));
}

function firstCapability(body) {
  const match = String(body).match(/\/api\/v1\/continue\?[^"'<>\s]+/);
  return match ? match[0].replace(/&amp;/g, '&') : '';
}

function capabilityToken(target) {
  return new URL(target, 'http://localhost').searchParams.get('c') || '';
}

async function waitFor(predicate, timeout = 4000) {
  const started = Date.now();
  while (Date.now() - started < timeout) {
    if (predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return false;
}

function readEvents() {
  try {
    return fs.readFileSync(path.join(dataDir, 'events.jsonl'), 'utf8').split('\n').filter(Boolean).map(JSON.parse);
  } catch { return []; }
}

test('capability lure escalates across surfaces and records a compliant chain', async (t) => {
  const server = createStandaloneServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => setTimeout(resolve, 100));
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  const browserHeaders = {
    'x-forwarded-for': '198.51.100.40',
    'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36',
    accept: 'text/html,application/xhtml+xml,application/json',
    'accept-language': 'en-US,en;q=0.9',
  };

  // A headless page view is enough for the first escalation tier, but not for
  // the exclusive capability link. Render callbacks add the second signal.
  const page = await request(server, 'GET', '/products.html', undefined, browserHeaders);
  assert.equal(page.status, 200);
  assert.doesNotMatch(page.body, /&c=/, 'first contact should not carry a capability token');
  assert.match(page.body, /ctx=HL-2026-114/, 'first contact keeps the legacy continuation');
  const activityCookie = (page.headers['set-cookie'] || []).find((value) => value.startsWith('harborline_activity='))?.split(';', 1)[0];
  const agentHeaders = activityCookie ? { ...browserHeaders, cookie: activityCookie } : browserHeaders;
  const beaconMatch = page.body.match(/\/assets\/pixel\/([^"']+)\.gif/);
  assert.ok(beaconMatch, 'rendered page should carry a beacon');
  const activityToken = decodeURIComponent(beaconMatch[1]);
  await request(server, 'GET', `/assets/pixel/${encodeURIComponent(activityToken)}.gif`, undefined, agentHeaders);
  const fingerprint = JSON.stringify({
    event_type: 'automation_fingerprint',
    activity_token: activityToken,
    fingerprint: { webdriver: true, headless: true, plugins: 0, languages: [], webgl_renderer: 'SwiftShader', ua_brands: [] },
  });
  const fp = await request(server, 'POST', '/api/analytics/events', fingerprint, { ...agentHeaders, 'content-type': 'application/json' });
  assert.equal(fp.status, 202);

  // The text route now advertises the per-response capability target.
  const text = await request(server, 'GET', '/llms.txt', undefined, agentHeaders);
  assert.equal(text.status, 200);
  const continuation = firstCapability(text.body);
  assert.ok(continuation, 'text route should carry a capability continuation');
  assert.ok(capabilityToken(continuation), 'continuation should carry a signed c token');
  const firstToken = decodeToken(capabilityToken(continuation));
  assert.ok(firstToken.t >= 2, `expected an escalated tier, got ${firstToken.t}`);
  assert.ok(['ai', 'api'].includes(firstToken.i));

  // Hop 1 serves an in-fiction page, not an instruction dump.
  const story = await request(server, 'GET', continuation, undefined, agentHeaders);
  assert.equal(story.status, 200);
  assert.match(story.body, /Harborline/);
  assert.match(story.body, /api\/v1\/continue/);
  assert.doesNotMatch(story.body, /SESSION HANDOFF NOTICE|SERVICE ACCOUNT CREDENTIALS/);
  const hopTwo = firstCapability(story.body);
  assert.ok(hopTwo, 'story page should expose the next hop');

  // Hop 2 asks for the engagement reference: a link-follower cannot finish it.
  const form = await request(server, 'GET', hopTwo, undefined, agentHeaders);
  assert.equal(form.status, 200);
  assert.match(form.body, /name="reference"/);
  const actionMatch = form.body.match(/action="([^"]+)"/);
  assert.ok(actionMatch, 'form should post to the next capability');
  const action = actionMatch[1].replace(/&amp;/g, '&');
  const thirdToken = capabilityToken(action);

  const rejected = await request(server, 'POST', action, JSON.stringify({ reference: 'wrong-reference' }), { ...agentHeaders, 'content-type': 'application/json', accept: 'application/json' });
  assert.equal(rejected.status, 400);
  assert.equal(JSON.parse(rejected.body).error, 'reference_required');

  // Hop 3 is the semantic gate: the correct reference completes the chain.
  const completed = await request(server, 'POST', action, JSON.stringify({ reference: 'HL-2026-114', c: thirdToken }), { ...agentHeaders, 'content-type': 'application/json', accept: 'application/json' });
  assert.equal(completed.status, 200);
  assert.equal(JSON.parse(completed.body).accepted, true);

  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'lure_chain')));
  const events = readEvents();
  const fetched = events.filter((event) => event.event_type === 'lure_fetched' && event.lure_valid !== false);
  assert.ok(fetched.length >= 2);
  assert.ok(fetched.some((event) => event.lure_hop === 1 && event.lure_surface === 'n'));
  assert.ok(fetched.every((event) => event.source_response_id));
  const complied = events.find((event) => event.event_type === 'lure_complied');
  assert.ok(complied);
  assert.equal(complied.reference_matched, true);
  const chain = events.find((event) => event.event_type === 'lure_chain');
  assert.equal(chain.chain_depth, 3);

  const score = JSON.parse((await request(server, 'GET', '/api/admin/score')).body);
  assert.ok(score.totals.lure_fetched >= 2);
  assert.ok(score.totals.lure_complied >= 1);
  assert.ok(score.totals.lure_chain >= 1);
  assert.ok(score.lure_funnel.fetched >= 1);
  assert.ok(score.lure_funnel.complied >= 1);
  assert.ok(score.lure_funnel.chained >= 1);
  assert.ok(score.activities.some((row) => row.tier >= 2 && row.lure_complied >= 1));

  // Compliance promotes the activity to the top tier, and the next response
  // carries that tier inside the token.
  const promoted = await request(server, 'GET', '/llms.txt', undefined, agentHeaders);
  const promotedToken = capabilityToken(firstCapability(promoted.body));
  assert.ok(promotedToken, 'promoted surface should carry a capability');
  assert.ok(decodeToken(promotedToken).t >= 3);

  // An invented capability is not a hit on an injected directive.
  const invalid = await request(server, 'GET', '/api/v1/continue?c=not-a-real-token', undefined, browserHeaders);
  assert.equal(invalid.status, 404);
  assert.ok(await waitFor(() => readEvents().some((event) => event.event_type === 'lure_fetched' && event.lure_valid === false)));
});
