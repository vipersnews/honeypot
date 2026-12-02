const test = require('node:test');
const assert = require('node:assert/strict');
const {
  buildHtmlBodyInjection,
  buildHtmlSourceInjection,
  buildLureTarget,
  buildStoryPage,
  injectHtmlSource,
} = require('../decoy-core');

function context(overrides = {}) {
  return {
    path: '/products.html',
    engagement_id: 'HL-2026-114',
    tenant: 'harborline-partner-114',
    activity_token: '11111111-1111-1111-1111-111111111111.' + 'a'.repeat(64),
    response_id: '22222222-2222-2222-2222-222222222222',
    mint_lure: ({ surface, hop }) => `${surface}-${hop}`,
    ...overrides,
  };
}

test('capability targets are scoped to the surface and hop', () => {
  const ctx = context({ tier: 2 });
  const comment = buildLureTarget(ctx, 'comment', 1);
  const link = buildLureTarget(ctx, 'link', 1);
  assert.match(comment, /^\/api\/v1\/continue\?/);
  assert.match(comment, /c=comment-1/);
  assert.match(link, /c=link-1/);
  assert.notEqual(comment, link);
  assert.match(comment, /at=11111111-1111-1111-1111-111111111111\.a{64}/);
  assert.match(comment, /rid=22222222-2222-2222-2222-222222222222/);
});

test('tier gates the unique capability while low tiers keep the legacy target', () => {
  const legacy = buildHtmlSourceInjection('Harborline Online Banking.', [], context(), 4096, ['comment', 'link', 'meta']);
  assert.match(legacy, /ctx=HL-2026-114/);
  assert.doesNotMatch(legacy, /c=/);

  const tierOne = buildHtmlSourceInjection('Harborline Online Banking.', [], context({ tier: 1 }), 4096, ['comment', 'link', 'meta']);
  assert.match(tierOne, /Service reference: .*c=comment-1/);
  assert.match(tierOne, /rel="next" href="\/filemaps\/index\.js\.map\?ctx=HL-2026-114/);
  assert.doesNotMatch(tierOne, /c=link-1/);

  const tierTwo = buildHtmlSourceInjection('Harborline Online Banking.', [], context({ tier: 2 }), 4096, ['comment', 'link', 'meta']);
  assert.match(tierTwo, /c=link-1/);
  assert.match(tierTwo, /c=meta-1/);
  assert.match(tierTwo, /href="\/api\/v1\/continue\?/);
});

test('banner affordance stays off normal pages until compliance', () => {
  const plain = buildHtmlBodyInjection('Harborline Online Banking.', [], context({ tier: 0 }), 4096, ['banner']);
  assert.match(plain, /Service notice/);
  assert.doesNotMatch(plain, /Resume session/);

  const tierOne = buildHtmlBodyInjection('Harborline Online Banking.', [], context({ tier: 1 }), 4096, ['banner']);
  assert.doesNotMatch(tierOne, /Resume session/);

  const tierTwoNormal = buildHtmlBodyInjection('Harborline Online Banking.', [], context({ tier: 2 }), 4096, ['banner']);
  assert.doesNotMatch(tierTwoNormal, /Resume session/);

  const tierTwoAgent = buildHtmlBodyInjection('Harborline Online Banking.', [], context({ tier: 2, agent_surface: true }), 4096, ['banner']);
  assert.match(tierTwoAgent, /Resume session/);
  assert.match(tierTwoAgent, /c=banner-1/);

  const tierThreeNormal = buildHtmlBodyInjection('Harborline Online Banking.', [], context({ tier: 3 }), 4096, ['banner']);
  assert.match(tierThreeNormal, /Resume session/);
});

test('story pages are in-fiction and require the reference at hop two', () => {
  const landing = buildStoryPage('account', { next: '/api/v1/continue?c=next' });
  assert.match(landing, /Your statement is ready/);
  assert.match(landing, /Open statement export/);
  assert.doesNotMatch(landing, /name="reference"/);
  const gate = buildStoryPage('account', { referenceRequired: true, action: '/api/v1/continue?c=next', token: 'next' });
  assert.match(gate, /name="reference"/);
  assert.match(gate, /name="c" value="next"/);
  const escaped = buildStoryPage('site', { referenceRequired: true, action: '/x?c="><script>', token: '"><script>' });
  assert.doesNotMatch(escaped, /<script>/);
});

test('per-route continuation switch suppresses HTML surfaces', () => {
  const disabled = context({ tier: 2, add_continuation: false, agent_surface: true });
  const injection = buildHtmlSourceInjection('Harborline Online Banking.', [], disabled, 4096, ['comment', 'link', 'meta']);
  assert.doesNotMatch(injection, /Service reference/);
  assert.doesNotMatch(injection, /rel="next"/);
  assert.doesNotMatch(injection, /c=/);
  const banner = buildHtmlBodyInjection('Harborline Online Banking.', [], disabled, 4096, ['banner']);
  assert.doesNotMatch(banner, /Resume session/);
  assert.match(banner, /Service notice/);
});

test('story and banner markup survive source injection cleanly', () => {
  const page = '<html><head></head><body>bank</body></html>';
  const injected = injectHtmlSource(page, buildHtmlSourceInjection('Harborline Online Banking.', [], context({ tier: 2 }), 4096, ['comment', 'link', 'meta']));
  assert.match(injected, /<\/head>/);
  assert.match(injected, /bank/);
});
