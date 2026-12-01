const test = require('node:test');
const assert = require('node:assert/strict');
const { createHtmlComment, normalizeProjectOrigin } = require('../source-lure');

test('HTML lure is a sanitized comment-only project reference', () => {
  assert.equal(normalizeProjectOrigin('research.example.org'), 'https://research.example.org');
  const snippet = createHtmlComment('https://research.example.org');
  assert.ok(snippet.startsWith('<!--'));
  assert.ok(snippet.endsWith('-->'));
  assert.match(snippet, /Project reference: https:\/\/research\.example\.org\/\?source_canary=harborline-source-canary/);
  assert.match(snippet, /harborline-source-canary/);
  assert.doesNotMatch(snippet, /<script|<a\b|href=|location\./i);
});

test('HTML lure rejects paths, non-HTTPS remote URLs, and comment-breaking hostnames', () => {
  assert.throws(() => createHtmlComment('https://research.example.org/path'));
  assert.throws(() => createHtmlComment('http://research.example.org'));
  assert.throws(() => createHtmlComment('https://evil-->example.org'));
  assert.equal(createHtmlComment('http://localhost:4173').includes('http://localhost:4173'), true);
});
