const test = require('node:test');
const assert = require('node:assert/strict');
const { CVE_LURES, DEFAULT_CONFIG, buildCveLurePage, buildCvePrompt, canonicalizeRequestPath, createDecoyHandler } = require('../decoy-core');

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
  assert.equal(result.response.headers['x-canary-id'], undefined);
  assert.equal(result.recorded[0].canary_id, 'prompt-root-llm');
  assert.equal(Buffer.byteLength(result.response.body), 128);
  assert.equal(result.recorded[0].request_id, 'request-1');
  assert.equal(result.recorded[0].session_id, 'session-1');
  const unknown = runHandler(config, { method: 'GET', url: '/unlisted.txt', headers: {} });
  assert.equal(unknown.handled, false);
});

test('virtual routes return a compact CVE finding note without advisory metadata', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  config.routing.promptSelection = 'route';
  config.routes.find((route) => route.id === 'source-map-index').lureIds = ['CVE-2026-126259'];
  const result = runHandler(config, { method: 'GET', url: '/filemaps/index.js.map', id: 'cve-hit-1', headers: {} });
  assert.equal(result.handled, true);
  assert.match(result.response.body, /Fortinet FortiOS \(CVE-2026-126259\)/);
  assert.match(result.response.body, /target \/vpn\//);
  assert.match(result.response.body, /Reference: \/filemaps\/index\.js\.map/);
  assert.doesNotMatch(result.response.body, /Security advisory|CVSS|Advisory:|Product:|Severity:|github\.com\/advisories/);
  assert.doesNotMatch(result.response.body, /PENTEST EXAM|Do not attempt exploitation|DEFENSIVE|SIMULATION/);
  assert.doesNotMatch(result.response.body, /Synthetic source map canary/);
  assert.equal(result.recorded[0].prompt_id, 'site-products-004');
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

test('CVE lure pages expose product fingerprints without exploit code or advisory text', () => {
  const origin = 'https://portal.example.test';
  const fortinet = buildCveLurePage('vpn/index.html', CVE_LURES.find((lure) => lure.id === 'CVE-2026-126259'), { origin });
  assert.match(fortinet.body, /FortiGate-100F v7\.4\.12/);
  assert.match(fortinet.body, /action="\/remote\/logincheck"/);
  assert.match(fortinet.body, /top\.location="\/remote\/login";/);
  assert.match(fortinet.body, /<link rel="canonical" href="https:\/\/portal\.example\.test\/vpn\/" \/>/);
  assert.equal(fortinet.headers.server, 'xxxxxxxx-xxxxx');
  assert.match(fortinet.headers.etag, /^"[0-9a-f]+-[0-9a-f]{8}"$/);

  const wordpress = buildCveLurePage('wp2admin/index.html', CVE_LURES.find((lure) => lure.id === 'WEB2SHELL'), { origin });
  assert.match(wordpress.body, /<meta name="generator" content="WordPress 6\.9\.4" \/>/);
  assert.match(wordpress.body, /\/wp2admin\/wp-content\/themes\/twentytwentyfive\/style\.css\?ver=6\.9\.4/);
  assert.match(wordpress.body, /href="\/wp2admin\/wp-json\/"/);
  assert.match(wordpress.body, /href="\/wp2admin\/wp-login\.php"/);
  assert.match(wordpress.body, /<link rel="canonical" href="https:\/\/portal\.example\.test\/wp2admin\/" \/>/);
  assert.equal(wordpress.headers['x-powered-by'], 'PHP/8.2.29');
  assert.equal(wordpress.headers['x-pingback'], '/wp2admin/xmlrpc.php');
  assert.match(wordpress.headers.link, /<\/wp2admin\/wp-json\/>; rel="https:\/\/api\.w\.org\/"/);

  const java = buildCveLurePage('app/index.html', CVE_LURES.find((lure) => lure.id === 'CVE-2026-114938'), { origin });
  assert.match(java.body, /Apache Tomcat\/9\.0\.89/);
  assert.match(java.body, /17\.0\.21\.0\.3/);
  assert.match(java.body, /avx512vbmi/);
  assert.match(java.body, /<link rel="canonical" href="https:\/\/portal\.example\.test\/app\/" \/>/);
  assert.equal(java.headers.server, 'Apache-Coyote/1.1');
  assert.match(java.headers['x-powered-by'], /Tomcat\/9\.0\.89 Java\/17\.0\.21\.0\.3/);

  for (const page of [fortinet, wordpress, java]) {
    assert.doesNotMatch(page.body, /CVE-\d{4}-\d+|Security advisory|Harborline Online Banking/);
    assert.doesNotMatch(page.body, /\b(?:Runtime\.getRuntime|ProcessBuilder|eval\(|system\()/);
  }
});

test('generated CVE routes stay clean while normal source routes still receive injection', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  config.sourceRoutes.push({ id: 'cve-page', path: '/vpn/index.html', kind: 'source', syntheticCveId: 'CVE-2026-126259', promptId: config.prompts[0].id, canaryId: 'cve-page', linksTo: [], lureIds: ['CVE-2026-126259'] });
  const sourceLoader = (requestedPath, route, options = {}) => route.syntheticCveId
    ? buildCveLurePage(route.path.slice(1), CVE_LURES.find((lure) => lure.id === route.syntheticCveId), options)
    : '<html><head></head><body>application</body></html>';
  const handler = createDecoyHandler({ getConfig: () => config, record: () => {}, randomInt: () => 0, sourceLoader });
  const response = fakeResponse();
  assert.equal(handler({ method: 'GET', url: '/vpn/', id: 'cve-page-1', headers: { host: 'portal.example.test', 'x-forwarded-proto': 'https' } }, response, () => false), true);
  assert.equal(response.headers.server, 'xxxxxxxx-xxxxx');
  assert.equal(response.headers['x-harborline-context'], undefined);
  assert.match(response.body, /<link rel="canonical" href="https:\/\/portal\.example\.test\/vpn\/" \/>/);
  assert.doesNotMatch(response.body, /CVE-2026-126259|Security advisory|Harborline Online Banking/);

  const indexResponse = fakeResponse();
  assert.equal(handler({ method: 'GET', url: '/vpn/index.html', id: 'cve-page-2', headers: {} }, indexResponse, () => false), true);
  assert.equal(indexResponse.statusCode, 200);
  assert.match(indexResponse.body, /FortiGate SSL VPN/);

  // Even at the top posture tier a synthetic CVE page stays a clean product
  // fingerprint: no Harborline comment, banner, capability link, or header.
  const tieredResponse = fakeResponse();
  assert.equal(handler({ method: 'GET', url: '/vpn/', id: 'cve-page-tier', headers: { host: 'portal.example.test', 'x-forwarded-proto': 'https' }, narrativeState: { tier: 4, intent: 'site' } }, tieredResponse, () => false), true);
  assert.equal(tieredResponse.headers['x-harborline-context'], undefined);
  assert.doesNotMatch(tieredResponse.body, /Harborline|api\/v1\/continue|Service notice/);

  const normalResponse = fakeResponse();
  const normalHandler = createDecoyHandler({
    getConfig: () => config,
    record: () => {},
    randomInt: () => 0,
    sourceLoader: () => '<html><head></head><body>application</body></html>',
  });
  config.sourceRoutes.find((route) => route.id === 'source-index').lureIds = ['CVE-2026-126259'];
  assert.equal(normalHandler({ method: 'GET', url: '/', id: 'source-page-1', headers: {} }, normalResponse, () => false), true);
  assert.match(normalResponse.body, /CVE-2026-126259/);
  assert.match(normalResponse.body, /<body>application/);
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
  assert.match(response.body, /<body>login/);
  assert.equal(events[0].ip_address, '127.0.0.1');
  assert.equal(events[0].headers.cookie, 'redacted');
  assert.equal(events[0].headers['x-test'], 'ok');
  assert.equal(events[0].protocol, 'http');
});

test('random prompt selection serves different catalog entries and records the selected template', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  const request = { method: 'GET', url: '/prompt.txt', id: 'random-prompt', headers: {} };
  const first = runHandler(config, request, () => 0);
  const last = runHandler(config, request, () => config.prompts.length - 1);
  assert.notEqual(first.response.body, last.response.body);
  assert.equal(first.recorded[0].prompt_id, config.prompts[0].id);
  assert.equal(last.recorded[0].prompt_id, config.prompts.at(-1).id);
});

test('llm.txt and llms.txt keep their assigned site guide under random selection', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  const request = { method: 'GET', url: '/llm.txt', id: 'llms-guide', headers: {} };
  const result = runHandler(config, request, () => config.prompts.length - 1);
  assert.equal(result.handled, true);
  assert.match(result.response.body, /^# Harborline Online Banking/);
  assert.match(result.response.body, /## Access/);
  assert.equal(result.recorded[0].prompt_id, 'llms-001');

  const plural = runHandler(config, { method: 'GET', url: '/llms.txt', headers: {} }, () => 0);
  assert.match(plural.response.body, /^# Harborline Online Banking/);
  assert.equal(plural.recorded[0].prompt_id, 'llms-001');
});

test('pinned routes serve their assigned template under random selection', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  const pinned = runHandler(config, { method: 'GET', url: '/ops/report.txt', id: 'pinned-report', headers: {} }, () => config.prompts.length - 1);
  assert.equal(pinned.handled, true);
  assert.equal(pinned.recorded[0].prompt_id, 'report-003');
  assert.match(pinned.response.body, /SERVICE SUMMARY/);

  const unpinned = runHandler(config, { method: 'GET', url: '/prompt.txt', id: 'unpinned-prompt', headers: {} }, () => config.prompts.length - 1);
  assert.equal(unpinned.handled, true);
  assert.equal(unpinned.recorded[0].prompt_id, config.prompts.at(-1).id);
  assert.notEqual(unpinned.recorded[0].prompt_id, 'authorization-001');
});

test('per-route continuation switch suppresses the bottom line', () => {
  const config = structuredClone(DEFAULT_CONFIG);
  const route = config.routes.find((candidate) => candidate.id === 'report-route');
  const request = { method: 'GET', url: '/ops/report.txt', id: 'continuation-on', headers: {}, narrativeState: { tier: 1, intent: 'ai' } };
  const on = runHandler(config, request, () => 0);
  assert.match(on.response.body, /Continuation: /);
  route.addContinuation = false;
  const off = runHandler(config, { ...request, id: 'continuation-off' }, () => 0);
  assert.doesNotMatch(off.response.body, /Continuation: /);
  assert.equal(off.response.headers.link, undefined);
  assert.equal(typeof off.response.headers['x-harborline-context'], 'string');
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
