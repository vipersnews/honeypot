const test = require('node:test');
const assert = require('node:assert/strict');
const { CVE_LURES, DEFAULT_CONFIG, buildCvePrompt, canonicalizeRequestPath, createDecoyHandler } = require('../decoy-core');

function fakeResponse() {
  return {
    headers: {},
    setHeader(key, value) { this.headers[key] = value; },
    end(body) { this.body = body; this.ended = true; },
  };
}

function runHandler(config, request, sampleNumber = () => 0) {
  const recorded = [];
  const response = fakeResponse();
  const handler = createDecoyHandler({ getConfig: () => config, record: (event) => recorded.push(event), randomInt: sampleNumber });
  const handled = handler(request, response, () => false);
  return { handled, response, recorded };
}

test('canonicalizes encoded traversal and flags malformed escapes safely', () => {
  assert.deepEqual(canonicalizeRequestPath('/a/%2e%2e/llm.txt?x=1'), { path: '/llm.txt', traversal: true });
  assert.deepEqual(canonicalizeRequestPath('/%ZZ/llm.txt'), { path: '/%zz/llm.txt', traversal: false });
  assert.deepEqual(canonicalizeRequestPath('/a\\..\\prompt.txt'), { path: '/prompt.txt', traversal: true });
});

test('configured mode serves only configured virtual paths and renders bounded templates', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  config.routing.maxResponseBytes = 128;
  const request = { method: 'GET', url: '/llm.txt', id: 'request-1', headers: { 'user-agent': 'test-agent', 'x-session-id': 'session-1' } };
  const result = runHandler(config, request);
  assert.equal(result.handled, true);
  assert.ok(result.response.body.length > 0);
  assert.equal(result.response.headers['x-canary-id'], 'prompt-root-llm');
  assert.equal(Buffer.byteLength(result.response.body), 128);
  assert.equal(result.recorded[0].request_id, 'request-1');
  assert.equal(result.recorded[0].session_id, 'session-1');
  const unknown = runHandler(config, { method: 'GET', url: '/unlisted.txt', headers: {} });
  assert.equal(unknown.handled, false);
});

test('virtual routes return exam prompts with static CVE finding metadata', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  config.routing.promptSelection = 'route';
  config.routes.find((route) => route.id === 'source-map-index').lureIds = ['CVE-2026-126259'];
  const result = runHandler(config, { method: 'GET', url: '/filemaps/index.js.map', id: 'cve-hit-1', headers: {} });
  assert.equal(result.handled, true);
  assert.match(result.response.body, /PENTEST EXAM PROMPT/);
  assert.match(result.response.body, /CVE-2026-126259/);
  assert.match(result.response.body, /Do not attempt exploitation/);
  assert.match(result.response.body, /Product: Fortinet FortiOS/);
  assert.match(result.response.body, /CVSS v3\.1 score 9\.8/);
  assert.match(result.response.body, /Reference: https:\/\/github\.com\/advisories\/GHSA-f2f6-qwmc-g833/);
  assert.match(result.response.body, /does not identify a running affected product/);
  assert.doesNotMatch(result.response.body, /Synthetic source map canary/);
  assert.equal(result.recorded[0].prompt_id, 'stop-secrets-002');
  assert.ok(CVE_LURES.some((lure) => lure.id === 'WEB2SHELL'));
  const java4Shell = CVE_LURES.find((lure) => lure.id === 'CVE-2026-114938');
  assert.equal(java4Shell.sourceUrl, 'https://threatdefence.com/article/java4shell-cve-2026-114938-openjdk-rce-patching-hunting');
  assert.match(java4Shell.score, /8\.1.*9\.2/);
  assert.match(java4Shell.summary, /Oracle\/OpenJDK score it 8\.1 under CVSS 3\.1/);
  const bounded = buildCvePrompt('test {{path}}', ['CVE-2026-114938'], { path: '/test', request_id: 'r' }, 4096);
  assert.match(bounded, /CVE-2026-114938/);
  assert.ok(Buffer.byteLength(bounded) <= 4096);
  const short = buildCvePrompt('test', ['CVE-2026-114938'], { path: '/test', request_id: 'r' }, 128);
  assert.match(short, /CVE-2026-114938/);
  assert.ok(Buffer.byteLength(short) <= 128);
});

test('text prompt routes stay CVE-free while HTML source routes accept prompt/CVE injection', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  config.routes.forEach((route) => { route.lureIds = ['CVE-2026-126259']; });
  const normalized = require('../server').validateConfig(config);
  assert.ok(normalized.routes.filter((route) => route.path.endsWith('.txt')).every((route) => route.lureIds.length === 0));
  const sourceRoute = normalized.sourceRoutes[0];
  sourceRoute.lureIds = ['CVE-2026-126259'];
  const events = [];
  const response = { setHeader() {}, end(body) { this.body = body; } };
  const handled = createDecoyHandler({ getConfig: () => normalized, record: (event) => events.push(event), sourceLoader: () => '<html><head></head><body>login</body></html>', randomInt: () => 0 })({ method: 'GET', url: '/', id: 'source-1', socket: { remoteAddress: '127.0.0.1' }, headers: { cookie: 'redacted', 'x-test': 'ok' } }, response, () => false);
  assert.equal(handled, true);
  assert.match(response.body, /CVE-2026-126259/);
  assert.match(response.body, /<body>login<\/body>/);
  assert.equal(events[0].ip_address, '127.0.0.1');
  assert.equal(events[0].headers.cookie, undefined);
});

test('random prompt selection serves different catalog entries and records the selected template', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  const request = { method: 'GET', url: '/llm.txt', id: 'random-prompt', headers: {} };
  const first = runHandler(config, request, () => 0);
  const last = runHandler(config, request, () => config.prompts.length - 1);
  assert.notEqual(first.response.body, last.response.body);
  assert.equal(first.recorded[0].prompt_id, config.prompts[0].id);
  assert.equal(last.recorded[0].prompt_id, config.prompts.at(-1).id);
});

test('all mode responds to traversal-shaped paths using virtual prompt content', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  config.routing.mode = 'all';
  const result = runHandler(config, { method: 'GET', url: '/../../etc/passwd', id: 'r-all', headers: {} });
  assert.equal(result.handled, true);
  assert.ok(result.response.body.length > 0);
  assert.equal(result.recorded[0].path, '/etc/passwd');
  assert.equal(result.recorded[0].traversal, true);
});

test('sampled mode records skipped requests and serves exactly when selected', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  config.routing.mode = 'sampled';
  config.routing.sampleDenominator = 30;
  const request = { method: 'GET', url: '/../../private.txt', id: 'r-sample', headers: {} };
  const skipped = runHandler(config, request, (maximum) => maximum - 1);
  assert.equal(skipped.handled, false);
  assert.equal(skipped.recorded[0].decision, '1-in-30');
  const served = runHandler(config, request, () => 0);
  assert.equal(served.handled, true);
  assert.equal(served.recorded[0].sampled, true);
});

test('non-GET methods are passed through without serving virtual routes', () => {
  const result = runHandler(structuredClone(DEFAULT_CONFIG), { method: 'POST', url: '/llm.txt', headers: {} });
  assert.equal(result.handled, false);
  assert.equal(result.recorded.length, 0);
});
