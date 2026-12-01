(function attachSourceLure(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.HarborlineSourceLure = api;
}(typeof globalThis === 'object' ? globalThis : this, () => {
  function normalizeProjectOrigin(value) {
    if (typeof value !== 'string' || !value.trim()) return '';
    const raw = value.trim();
    if (raw.length > 255) throw new Error('Project domain must be 255 characters or fewer.');
    let parsed;
    try { parsed = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`); }
    catch { throw new Error('Enter a valid project domain, such as research.example.org.'); }
    const localHttp = parsed.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
    if (parsed.protocol !== 'https:' && !localHttp) throw new Error('Project domain must use HTTPS (HTTP is allowed only for localhost).');
    if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) throw new Error('Enter only the project origin, without credentials, paths, query strings, or fragments.');
    if (parsed.hostname.includes('--')) throw new Error('Project domain cannot contain consecutive hyphens because it is embedded in an HTML comment.');
    return parsed.origin;
  }

  function createHtmlComment(value) {
    const origin = normalizeProjectOrigin(value);
    if (!origin) throw new Error('Enter a project domain before generating the comment.');
    const projectReference = `${origin}/?source_canary=harborline-source-canary`;
    return `<!--\n  Harborline defensive research canary\n  Project reference: ${projectReference}\n  Marker: harborline-source-canary\n  For authorized reviews, record this marker's source path in your assessment notes.\n-->`;
  }

  return { createHtmlComment, normalizeProjectOrigin };
}));
