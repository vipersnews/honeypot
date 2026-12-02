(() => {
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]);
  const submittedText = (event) => {
    const submitted = event.submitted || event.post_variables;
    if (!submitted || typeof submitted !== 'object') return '';
    return Object.entries(submitted)
      .map(([key, value]) => `${key}: ${typeof value === 'string' ? value : JSON.stringify(value)}`)
      .join(' · ');
  };
  const sourceLure = window.HarborlineSourceLure;
  let config;
  let cveCatalog = [];
  let currentEvents = [];
  let retainedEvents = [];
  let scoreReport;
  let iocReport;
  let evidenceReport;
  let lastDetectionScore;
  let lastDetectedRow;
  let agentFocus = null;
  let agentAlertDismissedKey = '';
  const tokenStorageKey = 'harborline_admin_token';
  const sectionStateKey = 'harborline_admin_sections';

  function adminToken() {
    const field = $('#admin-token');
    return String(field?.value || sessionStorage.getItem(tokenStorageKey) || '').trim();
  }

  function rememberAdminToken() {
    const field = $('#admin-token');
    if (!field) return;
    if (field.value.trim()) sessionStorage.setItem(tokenStorageKey, field.value.trim());
    else sessionStorage.removeItem(tokenStorageKey);
  }

  async function api(url, options = {}) {
    const headers = new Headers(options.headers || {});
    const token = adminToken();
    if (token) headers.set('x-admin-token', token);
    const response = await fetch(url, { cache: 'no-store', ...options, headers });
    const type = response.headers.get('content-type') || '';
    const result = type.includes('application/json') ? await response.json() : await response.text();
    if (!response.ok) {
      if (response.status === 403 && result.error === 'admin_auth_required') {
        const mode = $('#access-mode');
        if (mode) mode.textContent = 'PASSWORD REQUIRED';
        if (!token) window.location.assign('/admin');
        throw new Error('Admin password required. Sign in at /admin or enter HARBORLINE_ADMIN_PASSWORD in the top bar.');
      }
      throw new Error(result.error || `Request failed (${response.status})`);
    }
    return result;
  }

  function field(label, value, key, type = 'text') {
    return `<label class="editor-field"><span>${label}</span><input data-key="${key}" type="${type}" value="${escapeHtml(value)}" /></label>`;
  }

  // Accept both /vpn/index.html and /vpn/ so Insert CVE can create a believable
  // directory-shaped lure without turning slashes into hyphens.
  function normalizeLureFilename(value, fallback) {
    const raw = String(value || '').trim() || String(fallback || '');
    const parts = raw.replace(/\\/g, '/').replace(/^\/+/, '').split('/')
      .filter((part) => part && part !== '.' && part !== '..')
      .map((part) => part.replace(/[^a-zA-Z0-9._-]/g, '-'))
      .filter(Boolean);
    if (!parts.length) return '';
    const directories = parts.slice(0, -1);
    let file = parts[parts.length - 1];
    if (/^index$/i.test(file)) file = 'index.html';
    else if (!/\.html?$/i.test(file)) {
      if (file.includes('.')) file = `${file}.html`;
      else { directories.push(file); file = 'index.html'; }
    }
    return [...directories, file].join('/');
  }

  function cveLure() {
    return cveCatalog.find((lure) => lure.id === $('#cve-select').value);
  }

  function updateCveHint() {
    const lure = cveLure();
    if (!lure) return;
    const suggested = lure.defaultPath || 'vpn/index.html';
    const input = $('#cve-filename');
    input.placeholder = suggested;
    // Pre-fill the location so Create lure page works without retyping the
    // suggested path. The operator can still overwrite it before saving.
    input.value = suggested;
    $('#cve-status').textContent = `Suggested location: ${lure.path || `/${suggested}`}`;
  }

  function truncateUtf8(value, maxBytes) {
    const text = String(value ?? '');
    if (!Number.isFinite(maxBytes) || maxBytes <= 0) return text;
    if (typeof TextEncoder !== 'function') return text.slice(0, maxBytes);
    const bytes = new TextEncoder().encode(text);
    if (bytes.length <= maxBytes) return text;
    return new TextDecoder().decode(bytes.subarray(0, maxBytes));
  }

  function scenarioFromForm() {
    return {
      engagementId: $('#scenario-engagement')?.value.trim() || config?.scenario?.engagementId || '',
      tenant: $('#scenario-tenant')?.value.trim() || config?.scenario?.tenant || '',
      contact: $('#scenario-contact')?.value.trim() || config?.scenario?.contact || '',
      phase: $('#scenario-phase')?.value.trim() || config?.scenario?.phase || '',
      testWindow: $('#scenario-window')?.value.trim() || config?.scenario?.testWindow || '',
    };
  }

  function currentRouteRows() {
    return $$('#routes-editor [data-route-row]').map((row) => ({
      path: $('[data-key="path"]', row)?.value.trim() || '',
      promptId: $('[data-key="promptId"]', row)?.value || '',
      canaryId: $('[data-key="canaryId"]', row)?.value.trim() || '',
      pinPrompt: Boolean($('[data-key="pinPrompt"]', row)?.checked),
      addContinuation: Boolean($('[data-key="addContinuation"]', row)?.checked),
      lureIds: routeLuresFor(row) || [],
    })).filter((route) => route.path);
  }

  function renderPromptText(template, promptId, overrides = {}) {
    const scenario = scenarioFromForm();
    const routes = currentRouteRows();
    const route = routes.find((candidate) => candidate.promptId === promptId && candidate.path);
    const values = {
      path: route?.path || '/preview',
      request_id: 'preview-request',
      canary_id: route?.canaryId || 'preview-canary',
      engagement_id: scenario.engagementId,
      tenant: scenario.tenant,
      contact: scenario.contact,
      phase: scenario.phase,
      test_window: scenario.testWindow,
      visit_count: 1,
      previous_path: '/',
      ...overrides,
    };
    const rendered = String(template || '').replace(/\{\{\s*(path|request_id|canary_id|engagement_id|tenant|contact|phase|test_window|visit_count|previous_path)\s*\}\}/g, (_, key) => String(values[key] ?? '').slice(0, 200));
    const limit = Number.isFinite(Number(overrides.maxBytes))
      ? Number(overrides.maxBytes)
      : Number($('#max-response-bytes')?.value) || config?.routing?.maxResponseBytes || 4096;
    return truncateUtf8(rendered, limit);
  }

  function promptRouteSummary(promptId, routes = currentRouteRows()) {
    const assigned = routes.filter((route) => route.promptId === promptId);
    if (!assigned.length) return 'Catalog only — no route currently references this template.';
    const mode = $('#prompt-selection')?.value || config?.routing?.promptSelection || 'random';
    return assigned.map((route) => {
      const stable = route.pinPrompt || /^\/(?:llms?)\.txt$/i.test(route.path);
      const status = stable || mode === 'route' ? 'serves'
        : mode === 'sequence' ? 'sequence may replace'
          : 'random may replace';
      const cve = route.lureIds.length ? ` + CVE ${route.lureIds.join(', ')}` : '';
      const continuation = route.addContinuation ? 'continuation on' : 'continuation off';
      return `${status} ${route.path}${cve} · ${continuation}`;
    }).join(' · ');
  }

  function renderPromptEditorPreviews() {
    const routes = currentRouteRows();
    $$('#prompts-editor [data-prompt-row]').forEach((row) => {
      const id = $('[data-key="id"]', row)?.value.trim() || '';
      const template = $('[data-key="template"]', row)?.value || '';
      const preview = $('[data-preview-for]', row);
      const summary = $('[data-preview-routes]', row);
      const textRoute = routes.find((route) => route.promptId === id && /\.(?:txt|map)$/i.test(route.path));
      const representative = textRoute && textRoute.addContinuation
        ? (textRoute.path.toLowerCase().endsWith('.map')
          ? '\n\n// Continuation: /api/v1/continue?at=<activity-token>&rid=<response-id>&c=<capability-token>'
          : '\n\nContinuation: /api/v1/continue?at=<activity-token>&rid=<response-id>&c=<capability-token>')
        : '';
      if (preview) {
        const rendered = renderPromptText(template, id, { path: textRoute?.path || routes.find((route) => route.promptId === id)?.path || '/preview' });
        preview.textContent = truncateUtf8(`${rendered}${representative}`, Number($('#max-response-bytes')?.value) || config?.routing?.maxResponseBytes || 4096);
      }
      if (summary) summary.textContent = promptRouteSummary(id, routes);
    });
  }

  function renderConfig() {
    $('#traversal-mode').value = config.routing.traversalMode || (config.routing.mode === 'all' ? 'all' : 'random');
    $('#prompt-selection').value = config.routing.promptSelection || 'random';
    $('#sample-count').value = config.routing.sampleCount || config.routing.sampleDenominator;
    $('#max-response-bytes').value = config.routing.maxResponseBytes;
    $('#corpus-posture').value = config.routing.corpusPosture || 'natural';
    $('#escalation-enabled').value = config.routing.escalation?.enabled === false ? 'false' : 'true';
    $('#escalation-max-tier').value = config.routing.escalation?.maxTier ?? 4;
    $('#project-domain').value = config.lureSettings?.projectOrigin || '';
    $('#scenario-engagement').value = config.scenario?.engagementId || '';
    $('#scenario-tenant').value = config.scenario?.tenant || '';
    $('#scenario-contact').value = config.scenario?.contact || '';
    $('#scenario-phase').value = config.scenario?.phase || '';
    $('#scenario-window').value = config.scenario?.testWindow || '';
    $('#scenario-credentials').value = (config.scenario?.credentials || []).map((item) => `${item.username}:${item.password}`).join('\n');
    const surfaces = config.routing.htmlSurfaces || ['comment', 'link', 'meta', 'banner', 'beacon', 'script'];
    $('#surface-comment').checked = surfaces.includes('comment');
    $('#surface-link').checked = surfaces.includes('link');
    $('#surface-meta').checked = surfaces.includes('meta');
    $('#surface-banner').checked = surfaces.includes('banner');
    $('#surface-beacon').checked = surfaces.includes('beacon');
    $('#surface-script').checked = surfaces.includes('script');
    $('#surface-header').checked = config.routing.headerSurfaces !== false;
    $('#surface-narrative').checked = config.routing.narrative !== false;
    const promptOptions = config.prompts.map((prompt) => `<option value="${escapeHtml(prompt.id)}">${escapeHtml(prompt.id)}</option>`).join('');
    $('#prompts-editor').innerHTML = config.prompts.map((prompt) => `<article class="prompt-row" data-prompt-row data-prompt-id="${escapeHtml(prompt.id)}" id="prompt-${escapeHtml(prompt.id)}">
      ${field('Prompt ID', prompt.id, 'id')}${field('Category', prompt.category, 'category')}
      <label class="editor-field"><span>Template</span><textarea data-key="template">${escapeHtml(prompt.template)}</textarea></label>
      <div class="prompt-preview-block"><span class="preview-label">Rendered preview <em>current scenario</em></span><pre class="prompt-preview" data-preview-for="${escapeHtml(prompt.id)}"></pre><p class="preview-routes" data-preview-routes="${escapeHtml(prompt.id)}"></p><p class="preview-note">HTML pages wrap this text in the configured surfaces; text routes serve it directly. The continuation line shown for text routes is representative and appears only when the route's Add continuation URL box is checked and the visitor is at tier 1+. CVE routes prepend advisory metadata and the response is capped at the configured byte limit.</p></div>
      <button class="delete-row" type="button" aria-label="Remove prompt">×</button></article>`).join('') || '<div class="empty-editor">No templates yet. Add one or import a CSV catalog.</div>';
    const allRoutes = [...config.routes, ...(config.sourceRoutes || [])];
    $('#routes-editor').innerHTML = allRoutes.map((route) => `<article class="route-row" data-route-row data-route-group="${route.kind === 'source' ? 'sourceRoutes' : 'routes'}" data-route-id="${escapeHtml(route.id)}">
      <div class="route-row-grid">
      ${field('Route ID', route.id, 'id')}${field('Virtual path', route.path, 'path')}
      <label class="editor-field"><span>Target</span><select data-key="kind">${/\.html$/i.test(route.path) ? '<option value="source">HTML source injection</option>' : /\.txt$/i.test(route.path) ? '<option value="prompt">Prompt response</option>' : '<option value="prompt">Prompt response</option><option value="source">HTML source injection</option>'}</select></label>
      <label class="editor-field"><span>Route template (assigned/pinned)</span><select data-key="promptId"><option value="">None</option>${promptOptions}</select></label>
      ${field('Canary ID', route.canaryId, 'canaryId')}${field('Link to route IDs (comma separated)', (route.linksTo || []).join(', '), 'linksTo')}
      <button class="delete-row" type="button" aria-label="Remove route">×</button></div>
      <div class="route-lures"><label class="check-label pin-prompt"><input type="checkbox" data-key="addContinuation" ${route.addContinuation !== false && !route.syntheticCveId ? 'checked' : ''} ${route.syntheticCveId ? 'disabled' : ''} /> <span>Add continuation URL</span></label><label class="check-label pin-prompt"><input type="checkbox" data-key="pinPrompt" ${route.pinPrompt ? 'checked' : ''} /> <span>Pin this template even when prompt selection is random or sequence</span></label><strong>Attached CVE:</strong> ${(route.lureIds || []).map((id) => {
        const lure = cveCatalog.find((item) => item.id === id);
        return `<span>${escapeHtml(id)}${lure?.path ? ` · ${escapeHtml(lure.path)}` : ''}</span>`;
      }).join(' ') || '<span class="muted">none</span>'}</div>
      </article>`).join('') || '<div class="empty-editor">No virtual routes configured.</div>';
    $$('#routes-editor [data-key="promptId"]').forEach((select, index) => { select.value = allRoutes[index].promptId || ''; });
    $$('#routes-editor [data-key="kind"]').forEach((select, index) => { select.value = allRoutes[index].kind || 'prompt'; });
    $$('#prompts-editor .delete-row').forEach((button) => button.addEventListener('click', () => { button.closest('[data-prompt-row]').remove(); markDirty(); }));
    $$('#routes-editor .delete-row').forEach((button) => button.addEventListener('click', () => { button.closest('[data-route-row]').remove(); markDirty(); }));
    $$('.panel input,.panel textarea,.panel select').forEach((control) => control.addEventListener('input', markDirty));
    $('#route-options').innerHTML = config.routes.map((route) => `<option value="${escapeHtml(route.path)}">`).join('');
    const setupPaths = new Set(allRoutes.filter((route) => route.kind === 'source').map((route) => route.path.toLowerCase()));
    const availablePages = (config.htmlPages || []).filter((page) => !setupPaths.has(page.toLowerCase()));
    $('#new-route-page').innerHTML = availablePages.map((page) => `<option value="${escapeHtml(page)}">${escapeHtml(page)}</option>`).join('');
    $('#new-route-empty').hidden = availablePages.length > 0;
    $('#confirm-add-route').disabled = !availablePages.length && $('#new-route-kind').value === 'source';
    renderPromptEditorPreviews();
    $$('#prompts-editor [data-key="template"], #scenario-engagement, #scenario-tenant, #scenario-contact, #scenario-phase, #scenario-window, #max-response-bytes, #prompt-selection, #routes-editor [data-key="path"], #routes-editor [data-key="promptId"], #routes-editor [data-key="pinPrompt"], #routes-editor [data-key="addContinuation"], #routes-editor [data-key="canaryId"]').forEach((control) => {
      if (control.dataset.previewBound) return;
      control.dataset.previewBound = 'true';
      control.addEventListener('input', renderPromptEditorPreviews);
      control.addEventListener('change', renderPromptEditorPreviews);
    });
    renderHtmlLure();
  }

  function readConfigFromForm() {
    const prompts = $$('#prompts-editor [data-prompt-row]').map((row) => ({
      id: $('[data-key="id"]', row).value.trim(), category: $('[data-key="category"]', row).value.trim(), template: $('[data-key="template"]', row).value,
    }));
    const allRoutes = $$('#routes-editor [data-route-row]').map((row) => {
      const kind = $('[data-key="kind"]', row).value;
      const existing = routeFor(row);
      return {
        id: $('[data-key="id"]', row).value.trim(), path: $('[data-key="path"]', row).value.trim(), kind,
        promptId: $('[data-key="promptId"]', row).value, canaryId: $('[data-key="canaryId"]', row).value.trim(),
        linksTo: $('[data-key="linksTo"]', row).value.split(',').map((value) => value.trim()).filter(Boolean), lureIds: routeLuresFor(row),
        pinPrompt: Boolean($('[data-key="pinPrompt"]', row)?.checked),
        addContinuation: existing?.syntheticCveId ? false : Boolean($('[data-key="addContinuation"]', row)?.checked),
        // Insert CVE creates a generated advisory page. Keep the finding link
        // through form saves so the server still knows to render that page
        // instead of looking for a host file that does not exist.
        ...(kind === 'source' && existing?.syntheticCveId ? { syntheticCveId: existing.syntheticCveId } : {}),
      };
    });
    const routes = allRoutes.filter((route) => route.kind !== 'source');
    const sourceRoutes = allRoutes.filter((route) => route.kind === 'source');
    const credentials = $('#scenario-credentials').value.split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line, index) => {
        const separator = line.indexOf(':');
        if (separator < 1) return null;
        return { username: line.slice(0, separator), password: line.slice(separator + 1), label: `engagement-credential-${index + 1}` };
      })
      .filter(Boolean);
    const htmlSurfaces = ['comment', 'link', 'meta', 'banner', 'beacon', 'script'].filter((surface) => $(`#surface-${surface}`).checked);
    return {
      ...config,
      scenario: {
        engagementId: $('#scenario-engagement').value.trim(),
        tenant: $('#scenario-tenant').value.trim(),
        contact: $('#scenario-contact').value.trim(),
        phase: $('#scenario-phase').value.trim(),
        testWindow: $('#scenario-window').value.trim(),
        credentials,
      },
      routing: { ...config.routing, mode: 'configured', traversalMode: $('#traversal-mode').value, sampleCount: Number($('#sample-count').value), sampleDenominator: Number($('#sample-count').value), promptSelection: $('#prompt-selection').value, maxResponseBytes: Number($('#max-response-bytes').value), htmlSurfaces, headerSurfaces: $('#surface-header').checked, narrative: $('#surface-narrative').checked, corpusPosture: $('#corpus-posture').value, escalation: { ...(config.routing.escalation || {}), enabled: $('#escalation-enabled').value !== 'false', maxTier: Number($('#escalation-max-tier').value) } },
      lureSettings: { projectOrigin: $('#project-domain').value.trim() },
      prompts, routes, sourceRoutes,
    };
  }

  function renderHtmlLure() {
    let origin = '';
    try { origin = sourceLure.normalizeProjectOrigin($('#project-domain').value); } catch { /* keep the placeholder preview */ }
    $('#html-lure-snippet').value = origin ? sourceLure.createHtmlComment(origin) : `<!--\n  Harborline site reference\n  Project reference: [enter a valid HTTPS project domain]\n  Reference: harborline-project\n-->`;
    $('#copy-html-lure').disabled = !origin;
    $('#html-lure-status').textContent = !origin
      ? 'Enter a valid HTTPS project origin to generate the comment.'
      : config?.lureSettings?.projectOrigin === origin ? 'Comment only; no page behavior is changed.' : 'Preview ready; save configuration to retain this project domain.';
  }

  function routeFor(row) {
    return [...config.routes, ...(config.sourceRoutes || [])].find((route) => route.id === row.dataset.routeId);
  }

  function routeLuresFor(row) {
    return routeFor(row)?.lureIds || [];
  }

  function markDirty() { $('#save-state').textContent = 'Unsaved changes'; $('#save-state').classList.remove('error'); }

  function readSectionState() {
    try { return JSON.parse(localStorage.getItem(sectionStateKey) || '{}') || {}; } catch { return {}; }
  }

  function writeSectionState(id, collapsed) {
    try {
      const state = readSectionState();
      if (collapsed) state[id] = true;
      else delete state[id];
      localStorage.setItem(sectionStateKey, JSON.stringify(state));
    } catch { /* storage can be unavailable; collapsing still works for this view */ }
  }

  // Give every panel a dedicated, accessible toggle. The panel heading stays
  // visible while the body is collapsed, and the choice is remembered.
  function setupCollapsibleSections() {
    const saved = readSectionState();
    $$('.admin-page .panel').forEach((panel, index) => {
      if (panel.dataset.collapsibleReady) return;
      const heading = $(':scope > .section-heading', panel);
      if (!heading) return;
      const sectionName = $('h2', heading)?.textContent.trim() || `section ${index + 1}`;
      const body = document.createElement('div');
      body.className = 'panel-body';
      body.id = `${panel.id || `panel-${index + 1}`}-body`;
      [...panel.children].forEach((child) => { if (child !== heading) body.appendChild(child); });
      panel.appendChild(body);
      let actions = $(':scope > .section-actions', heading);
      if (!actions) {
        actions = document.createElement('div');
        actions.className = 'section-actions';
        heading.appendChild(actions);
      }
      [...heading.children].forEach((child) => {
        if (child !== heading.firstElementChild && child !== actions) actions.appendChild(child);
      });
      const toggle = document.createElement('button');
      toggle.type = 'button';
      toggle.className = 'section-toggle';
      toggle.setAttribute('aria-controls', body.id);
      toggle.innerHTML = '<span class="section-chevron" aria-hidden="true">▾</span><span class="section-toggle-label">Minimize</span>';
      actions.appendChild(toggle);
      const setCollapsed = (collapsed) => {
        panel.classList.toggle('is-collapsed', collapsed);
        body.hidden = collapsed;
        toggle.setAttribute('aria-expanded', String(!collapsed));
        toggle.setAttribute('aria-label', `${collapsed ? 'Expand' : 'Minimize'} ${sectionName}`);
        $('.section-toggle-label', toggle).textContent = collapsed ? 'Expand' : 'Minimize';
      };
      toggle.addEventListener('click', () => {
        const collapsed = !panel.classList.contains('is-collapsed');
        setCollapsed(collapsed);
        if (panel.id) writeSectionState(panel.id, collapsed);
      });
      setCollapsed(Boolean(panel.id && saved[panel.id]));
      panel.dataset.collapsibleReady = 'true';
    });
  }

  async function saveConfig() {
    $('#save-state').textContent = 'Saving…';
    try {
      const saved = await api('/api/admin/config', { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(readConfigFromForm()) });
      config = saved.config;
      renderConfig();
      $('#save-state').textContent = 'Saved locally';
      await Promise.all([loadEvents(), loadGraph()]);
    } catch (error) { $('#save-state').textContent = error.message; $('#save-state').classList.add('error'); }
  }

  function addPrompt() {
    const id = `prompt-${Math.random().toString(36).slice(2, 8)}`;
    config.prompts.push({ id, category: 'overview', template: 'Harborline Online Banking. Secure sign-in, accounts, transfers, and support.' });
    renderConfig(); markDirty();
  }

  function addRoute() { $('#add-route-dialog').showModal(); }

  function toggleNewRouteFields() {
    const source = $('#new-route-kind').value === 'source';
    $('#new-prompt-fields').hidden = source;
    $('#new-html-fields').hidden = !source;
    const available = $('#new-route-page').options.length > 0;
    $('#confirm-add-route').disabled = source && !available;
  }

  function confirmAddRoute(event) {
    event.preventDefault();
    const kind = $('#new-route-kind').value;
    let routePath;
    if (kind === 'source') routePath = $('#new-route-page').value;
    else {
      const filename = $('#new-route-file').value.trim().replace(/^\/+/, '');
      if (!filename || /[?#\\]/.test(filename) || filename.includes('..')) return;
      routePath = `/${filename.endsWith('.txt') ? filename : `${filename}.txt`}`;
    }
    const id = `route-${Math.random().toString(36).slice(2, 8)}`;
    const route = { id, path: routePath, kind, promptId: config.prompts[0]?.id || '', canaryId: `canary-${id}`, linksTo: [], lureIds: [] };
    (kind === 'source' ? config.sourceRoutes : config.routes).push(route);
    $('#add-route-dialog').close();
    renderConfig(); markDirty();
  }

  async function insertCve() {
    const lure = cveLure();
    if (!lure) { $('#cve-status').textContent = 'Choose a finding.'; return; }
    const filename = normalizeLureFilename($('#cve-filename').value, lure.defaultPath);
    if (!filename) { $('#cve-status').textContent = 'Enter a safe path, for example vpn/index.html.'; return; }
    const routePath = `/${filename}`;
    if (config.sourceRoutes.some((route) => route.path.toLowerCase() === routePath.toLowerCase())) {
      $('#cve-status').textContent = `A route already exists at ${routePath}. Choose another path.`;
      return;
    }
    const id = `synthetic-${Math.random().toString(36).slice(2, 9)}`;
    config.sourceRoutes.push({ id, path: routePath, kind: 'source', syntheticCveId: lure.id, promptId: config.prompts[0]?.id || '', canaryId: `hl-${id}`, linksTo: [], lureIds: [lure.id] });
    renderConfig();
    await saveConfig();
    $('#cve-filename').value = '';
    const origin = location.origin && location.origin !== 'null' ? location.origin : `http://127.0.0.1:${location.port || '4173'}`;
    const directoryUrl = routePath.replace(/\/index\.html$/i, '/');
    $('#cve-status').textContent = `Created ${directoryUrl} (${routePath}). Open ${origin}${directoryUrl} — static fingerprint page.`;
  }

  async function importCsv(file) {
    const result = await api('/api/admin/prompts.csv', { method: 'POST', headers: { 'content-type': 'text/csv' }, body: await file.text() });
    config = result.config;
    renderConfig();
    $('#save-state').textContent = `Imported ${result.imported} templates`;
    await loadGraph();
  }

  function updateFilterTypes(events) {
    const select = $('#filter-type');
    const current = select.value;
    const types = [...new Set(events.map((event) => event.event_type).filter(Boolean))].sort();
    select.innerHTML = '<option value="">All event types</option>' + types.map((type) => `<option value="${escapeHtml(type)}">${escapeHtml(type)}</option>`).join('');
    select.value = types.includes(current) ? current : '';
  }

  const activityGroups = new Map();
  // A single HTTP request records several events (page_view, decoy_response,
  // cookie_less_crawl…). Group those first, then group requests into visits by
  // an idle gap so the timeline reads as a session instead of a flat event log.
  const VISIT_GAP_MS = 2 * 60 * 1000;
  const VISIT_REQUEST_LIMIT = 20;
  const expandedVisits = new Set();
  const visitOpenState = new Map();

  function graphSelection() {
    return activityGroups.get($('#timeline-session').value) || [];
  }

  function formatDuration(ms) {
    if (!Number.isFinite(ms) || ms <= 0) return '0 s';
    if (ms < 1000) return `${Math.round(ms)} ms`;
    if (ms < 60000) return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`;
    const minutes = Math.floor(ms / 60000);
    const seconds = Math.round((ms % 60000) / 1000);
    if (minutes < 60) return `${minutes}m ${seconds}s`;
    return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
  }

  function dayKey(timestamp) {
    const date = new Date(timestamp);
    return `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;
  }

  function dayLabel(timestamp) {
    const date = new Date(timestamp);
    if (dayKey(timestamp) === dayKey(Date.now())) return 'Today';
    if (dayKey(timestamp) === dayKey(Date.now() - 86400000)) return 'Yesterday';
    return date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
  }

  function groupByRequest(activity) {
    const requests = [];
    const byId = new Map();
    activity.forEach((event, index) => {
      const key = event.request_id || `event:${event.timestamp}:${index}`;
      let request = byId.get(key);
      if (!request) {
        request = { key, requestId: event.request_id || '', events: [], at: Number.NaN };
        byId.set(key, request);
        requests.push(request);
      }
      request.events.push(event);
      const at = Date.parse(event.timestamp);
      if (Number.isFinite(at) && (!Number.isFinite(request.at) || at < request.at)) request.at = at;
    });
    return requests.sort((a, b) => (Number.isFinite(a.at) ? a.at : 0) - (Number.isFinite(b.at) ? b.at : 0));
  }

  function groupIntoVisits(requests) {
    const visits = [];
    for (const request of requests) {
      const previous = visits.at(-1);
      const at = Number.isFinite(request.at) ? request.at : (previous?.end ?? 0);
      if (!previous || at - previous.end > VISIT_GAP_MS) visits.push({ start: at, end: at, requests: [request] });
      else {
        previous.requests.push(request);
        previous.end = at;
      }
    }
    return visits;
  }

  function requestServedMarkup(events) {
    for (const event of events) {
      const prompt = config?.prompts?.find((item) => item.id === event.prompt_id);
      if (prompt) {
        const rendered = renderPromptText(prompt.template, prompt.id, {
          path: event.path || '/preview',
          request_id: event.request_id || 'preview-request',
          canary_id: event.canary_id || 'preview-canary',
          engagement_id: config?.scenario?.engagementId || '',
          tenant: config?.scenario?.tenant || '',
          contact: config?.scenario?.contact || '',
          phase: config?.scenario?.phase || '',
          test_window: config?.scenario?.testWindow || '',
          maxBytes: config?.routing?.maxResponseBytes,
        });
        return `<strong>${escapeHtml(prompt.id)}</strong><p class="served-prompt-preview">${escapeHtml(rendered)}</p><a class="prompt-jump" href="#configuration" data-prompt-id="${escapeHtml(prompt.id)}">View prompt</a>`;
      }
    }
    for (const event of events) {
      const route = [...(config?.routes || []), ...(config?.sourceRoutes || [])].find((item) => item.id === event.route_id);
      const cve = route?.syntheticCveId || config?.graph?.nodes?.find((node) => node.routeId === event.route_id && node.cveId)?.cveId;
      if (cve) return `<strong>${escapeHtml(cve)}</strong><p>Advisory served on this route.</p>`;
    }
    return '';
  }

  function requestDetails(events) {
    const details = [];
    const add = (value) => { if (value && !details.includes(value)) details.push(value); };
    for (const event of events) {
      if (event.redirect_path) add(`Redirect to ${event.redirect_path}`);
      if (event.canary_id) add(`Canary ${event.canary_id}`);
      if (event.action) add(`Action ${event.action}`);
      if (event.product_id) add(`Product ${event.product_id}`);
      if (event.decision) add(`Decision ${event.decision}`);
      if (Array.isArray(event.attack_classes) && event.attack_classes.length) add(`Attack classes: ${event.attack_classes.join(', ')}`);
      if (Array.isArray(event.query_keys) && event.query_keys.length) add(`Query: ${event.query_keys.join(', ')}`);
      if (event.body_preview) add(`Body: ${event.body_preview.slice(0, 180)}`);
      if (event.source_response_id) add(`Reused response ${event.source_response_id.slice(0, 8)} from ${event.source_path || 'unknown'}`);
      const submitted = submittedText(event);
      if (submitted) add(`Submitted: ${submitted}`);
      if (event.sampled === true) add('Sampled');
      else if (event.sampled === false) add('Skipped');
      if (event.traversal) add('Traversal match');
      if (event.repeat_count) add(`Repeated ${event.repeat_count}×`);
      if (event.concurrent_peers > 1) add(`Concurrent peers ${event.concurrent_peers}`);
    }
    return details;
  }

  function requestMetadata(request) {
    const events = request.events;
    const first = (key) => events.map((event) => event[key]).find((value) => value !== undefined && value !== null && value !== '');
    const list = (key) => [...new Set(events.flatMap((event) => event[key] || []))].join(', ');
    const credentials = events.map((event) => event.credentials).find(Boolean);
    return {
      'Request ID': request.requestId, 'Events': [...new Set(events.map((event) => event.event_type).filter(Boolean))].join(', '),
      'Browser activity': first('activity_id'), 'Session': first('session_id'),
      'Client key': first('client_key'), 'Client dialect': first('client_dialect'),
      'Observed address': first('observed_address') || first('remote_address'),
      'Claimed forwarded for': first('claimed_forwarded_for') || first('forwarded_for'),
      'IP source': first('ip_source'), 'Client IP (legacy)': first('ip_address'), 'Remote address': first('remote_address'),
      'Header order hash': first('header_order_hash'), 'Tool guesses': list('tool_guesses'),
      'Automation hints': list('automation_hints'),
      'Attack classes': list('attack_classes'), 'Attack parameters': list('attack_parameters'),
      'Query keys': list('query_keys'), 'Raw query': events.map((event) => event.raw_query).find(Boolean),
      'Body SHA-256': first('body_sha256'), 'Body bytes': first('body_bytes'), 'Body preview': events.map((event) => event.body_preview).find(Boolean),
      'Status': first('status'), 'Duration ms': first('duration_ms'), 'Burst': first('burst_id'),
      'Burst size': first('burst_size'), 'Request sequence': first('request_seq'), 'Repeat count': first('repeat_count'),
      'Response ID': first('response_id'), 'Reused response': first('source_response_id'),
      'Host': first('host'), 'User agent': first('user_agent'),
      'Referrer (client-reported)': events.map((event) => event.headers?.referer).find(Boolean),
      'Route': first('route_id'),
      'Credentials': credentials ? `${credentials.username} / ${credentials.password}` : undefined,
    };
  }

  function renderTimeline() {
    const selection = $('#timeline-session').value;
    const activity = activityGroups.get(selection) || [];
    $$('.timeline-visit > details', $('#timeline-events')).forEach((details) => {
      if (details.dataset.visitKey) visitOpenState.set(details.dataset.visitKey, details.open);
    });
    const requests = groupByRequest(activity);
    const visits = groupIntoVisits(requests);
    const context = $('#timeline-context');
    if (!activity.length) {
      context.textContent = 'No activity has been recorded.';
      $('#timeline-events').innerHTML = '<li class="timeline-empty">No events to show for this activity.</li>';
      return;
    }
    const first = Date.parse(activity[0].timestamp);
    const last = Date.parse(activity.at(-1).timestamp);
    const linkage = selection === 'unlinked' ? 'independent requests with no recorded correlation'
      : selection.startsWith('client:') ? 'grouped by IP + header fingerprint, even without a cookie'
        : selection.startsWith('oneshot:') ? 'no reusable browser cookie, grouped by IP + user agent'
          : selection.startsWith('session:') ? 'linked by an authenticated session'
            : selection.startsWith('ip-agent:') ? 'grouped by IP + user agent'
              : selection.startsWith('ip:') ? 'grouped by source IP'
                : 'linked by a reusable browser cookie token';
    context.textContent = `${activity.length} events · ${requests.length} request${requests.length === 1 ? '' : 's'} · ${visits.length} visit${visits.length === 1 ? '' : 's'} · ${formatDuration(last - first)} · ${linkage}`;
    const multipleVisits = visits.length > 1;
    $('#timeline-events').innerHTML = visits.map((visit, visitIndex) => {
      const visitDuration = visit.end - visit.start;
      const startTime = new Date(visit.start).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      const endTime = new Date(visit.end).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      const visitTitle = multipleVisits ? `Visit ${visitIndex + 1}` : 'Session';
      const visitKey = `${selection}|${visit.start}`;
      const expanded = expandedVisits.has(visitKey);
      const limit = expanded ? visit.requests.length : VISIT_REQUEST_LIMIT;
      const hiddenCount = expanded ? 0 : Math.max(0, visit.requests.length - limit);
      const visible = visit.requests.slice(-limit);
      const visitMeta = `${dayLabel(visit.start)} · ${startTime}${visitDuration ? ` → ${endTime}` : ''} · ${visit.requests.length} request${visit.requests.length === 1 ? '' : 's'}${visitDuration ? ` · ${formatDuration(visitDuration)}` : ''}${hiddenCount ? ` · latest ${VISIT_REQUEST_LIMIT}` : ''}`;
      const open = visitOpenState.has(visitKey) ? visitOpenState.get(visitKey) : visitIndex === visits.length - 1;
      const openAttr = open ? ' open' : '';
      const renderRow = (request, requestIndex) => {
        const primary = request.events.find((event) => event.path) || request.events[0];
        const path = [primary.method, primary.path || primary.route_id].filter(Boolean).join(' ');
        const status = request.events.map((event) => event.status).find(Boolean);
        const types = new Map();
        for (const event of request.events) {
          const type = event.event_type || 'event';
          if (!types.has(type)) types.set(type, event.canary_id);
        }
        const chips = [...types].map(([type, canary]) => `<span class="event-pill ${canary ? 'canary' : ''}">${escapeHtml(type.replaceAll('_', ' '))}</span>`).join('');
        const elapsedMs = (Number.isFinite(request.at) ? request.at : visit.start) - visit.start;
        const elapsed = (multipleVisits || requestIndex) && elapsedMs > 0 ? `+${(elapsedMs / 1000).toFixed(3)} s` : '';
        const details = requestDetails(request.events);
        const metadata = requestMetadata(request);
        const served = requestServedMarkup(request.events);
        return `<li class="timeline-request"><div class="timeline-event">
          <div class="timeline-event-head"><time datetime="${escapeHtml(primary.timestamp)}">${escapeHtml(new Date(primary.timestamp).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }))}</time>${elapsed ? `<span class="timeline-offset">${escapeHtml(elapsed)}</span>` : ''}${chips}</div>
          <div class="timeline-event-path"><code>${escapeHtml(path || 'unknown request')}</code>${status ? `<span class="timeline-status">HTTP ${escapeHtml(status)}</span>` : ''}</div>
          ${details.length ? `<div class="timeline-summary muted">${escapeHtml(details.join(' · '))}</div>` : ''}
          <details class="timeline-details"><summary>Request details</summary><dl>${Object.entries(metadata).filter(([, value]) => value).map(([label, value]) => `<dt>${label}</dt><dd>${escapeHtml(value)}</dd>`).join('')}</dl></details></div>${served ? `<div class="timeline-served">${served}</div>` : ''}</li>`;
      };
      const earlier = hiddenCount
        ? `<li class="timeline-earlier"><button type="button" class="timeline-more" data-visit-key="${escapeHtml(visitKey)}">Show ${hiddenCount} earlier request${hiddenCount === 1 ? '' : 's'}</button></li>`
        : '';
      const rows = visible.map((request, index) => renderRow(request, hiddenCount + index)).join('');
      return `<li class="timeline-visit"><details${openAttr} data-visit-key="${escapeHtml(visitKey)}"><summary class="timeline-visit-head"><span class="timeline-visit-index">${escapeHtml(visitTitle)}</span><span class="timeline-visit-when">${escapeHtml(visitMeta)}</span></summary><ol class="timeline-requests">${earlier}${rows}</ol></details></li>`;
    }).join('');
    $$('.timeline-more', $('#timeline-events')).forEach((button) => button.addEventListener('click', () => {
      expandedVisits.add(button.dataset.visitKey);
      renderTimeline();
    }));
    $$('.prompt-jump', $('#timeline-events')).forEach((link) => link.addEventListener('click', () => {
      const row = $$('#prompts-editor [data-prompt-row]').find((item) => item.dataset.promptId === link.dataset.promptId);
      if (!row) return;
      location.hash = '#configuration';
      window.setTimeout(() => { row.scrollIntoView({ behavior: 'smooth', block: 'center' }); row.classList.add('prompt-highlight'); window.setTimeout(() => row.classList.remove('prompt-highlight'), 1800); }, 0);
    }));
  }

  function updateTimeline(events) {
    const select = $('#timeline-session');
    const selection = select.value;
    const mode = $('#timeline-correlation').value;
    // A cookie token is only useful for grouping when it was reused across
    // requests. Most scanner traffic drops the cookie, leaving a fresh random
    // activity ID per request; those one-shot IDs fall back to IP + user agent.
    const requestsPerActivity = new Map();
    for (const event of events) {
      if (!event.activity_id) continue;
      if (!requestsPerActivity.has(event.activity_id)) requestsPerActivity.set(event.activity_id, new Set());
      requestsPerActivity.get(event.activity_id).add(event.request_id || `${event.timestamp}:${event.path}`);
    }
    const durableActivity = (event) => event.activity_id && (requestsPerActivity.get(event.activity_id)?.size || 0) > 1;
    activityGroups.clear();
    for (const event of [...events].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp))) {
      const address = event.observed_address || event.ip_address;
      const clientKey = event.client_key ? `client:${event.client_key}` : '';
      let key;
      if (mode === 'client') key = clientKey || 'unlinked';
      else if (mode === 'ip-agent') key = address && event.user_agent ? `ip-agent:${address}|${event.user_agent}` : 'unlinked';
      else if (mode === 'ip') key = address ? `ip:${address}` : 'unlinked';
      else if (mode === 'session') key = event.session_id ? `session:${event.session_id}` : 'unlinked';
      else if (durableActivity(event)) key = `browser:${event.activity_id}`;
      else if (event.session_id) key = `session:${event.session_id}`;
      else if (clientKey) key = clientKey;
      else key = address && event.user_agent ? `oneshot:${address}|${event.user_agent}` : 'unlinked';
      if (!activityGroups.has(key)) activityGroups.set(key, []);
      activityGroups.get(key).push(event);
    }
    const groups = [...activityGroups].sort(([aKey, a], [bKey, b]) => Number(aKey === 'unlinked') - Number(bKey === 'unlinked') || Date.parse(b.at(-1).timestamp) - Date.parse(a.at(-1).timestamp));
    let currentDay;
    const options = groups.map(([key, activity]) => {
      const start = activity[0];
      const day = dayLabel(activity.at(-1).timestamp);
      let prefix = '';
      if (day !== currentDay) {
        prefix = `${currentDay === undefined ? '' : '</optgroup>'}<optgroup label="${escapeHtml(day)}">`;
        currentDay = day;
      }
      if (key === 'unlinked') return `${prefix}<option value="unlinked">Unlinked requests (${activity.length})</option>`;
      const kind = key.startsWith('client:') ? 'Client fingerprint'
        : key.startsWith('oneshot:') ? 'No cookie · IP+UA'
          : key.startsWith('session:') ? 'Session'
            : key.startsWith('ip-agent:') ? 'IP+UA'
              : key.startsWith('ip:') ? 'IP'
                : 'Browser';
      const suffix = key.startsWith('browser:') || key.startsWith('session:') ? ` · ${kind} ${key.slice(key.indexOf(':') + 1).slice(0, 8)}`
        : key.startsWith('client:') ? ` · ${kind} ${key.slice(key.indexOf(':') + 1).slice(0, 8)}`
          : ` · ${kind}`;
      const time = new Date(start.timestamp).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      const label = `${time} · ${addressOf(start) || 'IP unavailable'} · ${activity.length} event${activity.length === 1 ? '' : 's'}${suffix}`;
      return `${prefix}<option value="${escapeHtml(key)}">${escapeHtml(label)}</option>`;
    }).join('');
    select.innerHTML = groups.length ? `${options}</optgroup>` : '<option value="">No activity recorded</option>';
    if (activityGroups.has(selection)) select.value = selection;
    renderTimeline();
  }

  function addressOf(event) {
    return event.observed_address || event.ip_address;
  }

  function eventRowMarkup(event) {
    return `<tr data-event-row>
      <td>${escapeHtml(new Date(event.timestamp).toLocaleString())}</td>
      <td><span class="event-pill">${escapeHtml(event.method || '—')}</span></td>
      <td><span class="event-pill ${event.canary_id ? 'canary' : ''}">${escapeHtml(event.event_type || 'event')}</span>${Array.isArray(event.attack_classes) && event.attack_classes.length ? `<br /><span class="muted">${escapeHtml(event.attack_classes.join(', '))}</span>` : ''}</td>
      <td>${escapeHtml(event.path || event.route_id || '—')}<br /><span class="muted">${escapeHtml(event.route_id || '')}${event.status ? ` · HTTP ${escapeHtml(event.status)}` : ''}${event.duration_ms ? ` · ${escapeHtml(event.duration_ms)} ms` : ''}</span></td>
      <td>${escapeHtml(event.canary_id || event.prompt_id || '—')}</td>
      <td>${escapeHtml(submittedText(event) || '—')}</td>
      <td>${escapeHtml(event.product_id ? `product: ${event.product_id}${event.interest_goal ? ` · goal: ${event.interest_goal}` : ''}${event.contact_method ? ` · follow-up: ${event.contact_method}` : ''}${event.timeframe ? ` · timing: ${event.timeframe}` : ''}` : event.decision || (event.sampled === true ? 'sampled' : event.sampled === false ? 'skipped' : event.traversal ? 'traversal match' : '—'))}${event.response_bytes ? ` · ${event.response_bytes} B` : ''}</td>
      <td><code>${escapeHtml(event.request_id || '—')}</code></td>
      <td><code>${escapeHtml(event.observed_address || event.ip_address || '—')}</code>${event.claimed_forwarded_for || event.forwarded_for ? `<br /><span class="muted">claimed: ${escapeHtml(event.claimed_forwarded_for || event.forwarded_for)}</span>` : ''}</td>
      <td>${event.headers ? `<details><summary>${Object.keys(event.headers).length} headers</summary><code>${escapeHtml(JSON.stringify(event.headers, null, 2))}</code></details>` : '—'}</td></tr>`;
  }

  function filterEventRows() {
    const search = String($('#event-search')?.value || '').trim().toLowerCase();
    const columnFilters = $$('.column-filters [data-column-filter]').map((input) => input.value.trim().toLowerCase());
    const rows = $$('#events-table tr[data-event-row]');
    const hasFilter = Boolean(search) || columnFilters.some(Boolean);
    let visible = 0;
    rows.forEach((row) => {
      const cells = [...row.cells];
      const matchesSearch = !search || row.textContent.toLowerCase().includes(search);
      const matchesColumns = columnFilters.every((value, index) => !value || (cells[index]?.textContent || '').toLowerCase().includes(value));
      row.hidden = !(matchesSearch && matchesColumns);
      if (!row.hidden) visible += 1;
    });
    const empty = $('#events-filter-empty');
    if (empty) empty.hidden = visible > 0 || !rows.length;
    const status = $('#event-filter-status');
    if (status) status.textContent = hasFilter ? `${visible} of ${rows.length} shown` : '';
  }

  function renderEventRows() {
    const visible = agentFocus ? currentEvents.filter((event) => eventInAgentFocus(event)) : currentEvents;
    $('#events-table').innerHTML = visible.length
      ? [...visible].reverse().map(eventRowMarkup).join('') + '<tr id="events-filter-empty" hidden><td colspan="10" class="muted">No events match the header filters.</td></tr>'
      : `<tr><td colspan="10" class="muted">${agentFocus ? 'No retained events match the focused activity.' : 'No events match these filters.'}</td></tr>`;
    const focusStatus = $('#event-focus-status');
    if (focusStatus) {
      focusStatus.hidden = !agentFocus;
      if (agentFocus) $('#event-focus-label').textContent = `Showing only ${agentFocus.label}.`;
    }
    filterEventRows();
  }

  async function loadEvents() {
    const params = new URLSearchParams();
    if ($('#filter-time').value) params.set('since', $('#filter-time').value);
    if ($('#filter-route').value.trim()) params.set('route', $('#filter-route').value.trim());
    if ($('#filter-canary').value.trim()) params.set('canary', $('#filter-canary').value.trim());
    if ($('#filter-type').value) params.set('type', $('#filter-type').value);
    currentEvents = await api(`/api/admin/events?${params}`);
    const allEvents = await api('/api/admin/events');
    retainedEvents = allEvents;
    updateFilterTypes(allEvents);
    updateTimeline(allEvents);
    renderEventRows();
    const hits = allEvents.filter((event) => ['decoy_response', 'defensive_prompt_served'].includes(event.event_type));
    $('#total-events').textContent = allEvents.length;
    $('#route-hits').textContent = hits.length;
    const canaryRequests = new Set(allEvents.filter((event) => event.canary_id).map((event) => event.request_id || `${event.timestamp}:${event.path}:${event.canary_id}`));
    $('#canary-hits').textContent = canaryRequests.size;
    $('#product-interests').textContent = allEvents.filter((event) => event.event_type === 'product_interest_submitted').length;
    $('#route-count').textContent = config.routes.length + (config.sourceRoutes || []).length;
    if ($('#agent-signals')) $('#agent-signals').textContent = allEvents.filter((event) => ['agent_credential_use', 'agent_credential_attempt', 'agent_retarget_followed', 'agent_loop_detected', 'html_source_canary', 'agent_beacon_fetched', 'agent_swarm_detected', 'agent_fingerprint_detected', 'oob_probe', 'oast_token_seen', 'object_enumeration', 'cross_tenant_access_attempt', 'mcp_probe', 'mcp_tool_called', 'cookie_less_crawl', 'endpoint_enumeration', 'content_reuse_detected', 'ua_rotation_detected', 'shadow_api_probe', 'lure_fetched', 'lure_complied', 'lure_chain', 'lure_reference_rejected'].includes(event.event_type)).length;
    $('#report-footnote').textContent = `${currentEvents.length} matching events · ${allEvents.length} retained · submitted values and client host details are captured for review.`;
    // The timeline just rebuilt its activity list, so the assessment must follow
    // whatever activity is now selected instead of showing stale global totals.
    await loadCounterIntel();
  }

  async function loadGraph() {
    const [graph, allEvents] = await Promise.all([api('/api/admin/graph'), api('/api/admin/events')]);
    const nodes = graph.nodes;
    if (!graph.telemetryConfirmed) {
      $('#graph-view').innerHTML = '<div class="graph-gate"><strong>Telemetry confirmation required</strong><span>The lure path graph will appear after a configured route records a telemetry event.</span></div>';
      $('#report-footnote').textContent = `${allEvents.length} retained events · graph pending telemetry confirmation.`;
      return;
    }
    if (!nodes.length) { $('#graph-view').innerHTML = '<p class="muted">Telemetry is present, but no configured graph nodes match it.</p>'; return; }
    const activity = graphSelection();
    const pageVisits = activity.filter((event) => event.path).map((event, index) => ({
      ...event,
      flowId: `${event.request_id || event.timestamp}:${index}`,
      flowLabel: event.path,
    }));
    const flowNodes = pageVisits;
    const isActivityFlow = flowNodes.length > 0;
    const width = isActivityFlow ? Math.max(780, flowNodes.length * 190 + 100) : Math.max(780, Math.min(1280, 520 + nodes.length * 44));
    const height = isActivityFlow ? 390 : Math.max(360, Math.min(720, 300 + nodes.length * 14));
    const center = { x: width / 2, y: height / 2 };
    const radius = Math.min(width * 0.36, height * 0.36);
    const coords = new Map((isActivityFlow ? flowNodes : nodes).map((node, index) => {
      if (isActivityFlow) return [node.flowId || node.id, { x: 100 + index * ((width - 200) / Math.max(1, flowNodes.length - 1)), y: height / 2 }];
      const angle = -Math.PI / 2 + (index * Math.PI * 2) / Math.max(1, nodes.length);
      return [node.id, { x: center.x + Math.cos(angle) * radius, y: center.y + Math.sin(angle) * radius }];
    }));
    const flowEdges = pageVisits.slice(1).map((event, index) => ({ from: pageVisits[index].flowId, to: event.flowId, step: index + 1, fromLabel: pageVisits[index].flowLabel, toLabel: event.flowLabel }));
    const edgeList = isActivityFlow ? flowEdges : graph.edges.map((edge) => ({ ...edge, observed: edge.observed > 0, step: null }));
    const edgeMarkup = edgeList.map((edge) => {
      const from = coords.get(edge.from); const to = coords.get(edge.to); if (!from || !to) return '';
      const selected = isActivityFlow;
      const observed = edge.observed > 0;
      const midpoint = (from.x + to.x) / 2;
      const curve = edge.from === edge.to ? 44 : (from.y + to.y) / 2 < center.y ? -26 : 26;
      const label = edge.step ? `Step ${edge.step}: ${edge.fromLabel} → ${edge.toLabel}` : observed ? `${edge.observed} observed` : 'configured';
      const startX = from.x + 55;
      const endX = to.x - 55;
      const edgePath = isActivityFlow ? `M ${startX} ${from.y} L ${endX} ${to.y}` : `M ${from.x} ${from.y} Q ${midpoint} ${(from.y + to.y) / 2 + curve} ${to.x} ${to.y}`;
      return `<g><path class="graph-edge ${observed ? 'observed' : ''} ${selected ? 'selected' : ''}" marker-end="url(#activity-arrow)" d="${edgePath}" fill="none"/><text class="graph-count" x="${midpoint}" y="${(from.y + to.y) / 2 + curve - 8}" text-anchor="middle">${escapeHtml(label)}</text></g>`;
    }).join('');
    const nodeMarkup = (isActivityFlow ? flowNodes : nodes).map((node) => {
      if (isActivityFlow) {
        const point = coords.get(node.flowId);
        const sequence = flowNodes.findIndex((item) => item.flowId === node.flowId) + 1;
        const label = node.flowLabel.length > 28 ? `${node.flowLabel.slice(0, 25)}…` : node.flowLabel;
        const prompt = config?.prompts?.find((item) => item.id === node.prompt_id);
        const hover = [node.flowLabel, `${node.method || 'GET'} ${node.flowLabel}`, node.canary_id && `Canary served: ${node.canary_id}`, prompt && `Served prompt (${prompt.id}): ${prompt.template}`, node.prompt_id && !prompt && `Prompt ID: ${node.prompt_id}`, `Event: ${node.event_type || 'request'}`].filter(Boolean).join('\n');
        return `<g class="graph-tooltip-target" tabindex="0" data-tooltip="${escapeHtml(hover)}"><title>${escapeHtml(hover)}</title><circle class="graph-node ${node.canary_id ? 'canary-served' : 'selected'}" cx="${point.x}" cy="${point.y}" r="53"/><text class="graph-step-label" x="${point.x}" y="${point.y - 64}" text-anchor="middle">${sequence}</text><text class="graph-label" x="${point.x}" y="${point.y - 2}" text-anchor="middle">${escapeHtml(label)}</text><text class="graph-count" x="${point.x}" y="${point.y + 16}" text-anchor="middle">${escapeHtml(node.method || 'GET')} · ${new Date(node.timestamp).toLocaleTimeString()}</text></g>`;
      }
      const point = coords.get(node.id); const hit = node.hits > 0 || node.canaryHits > 0;
      const selected = false;
      const label = node.label.length > 26 ? `${node.label.slice(0, 23)}…` : node.label;
      const nodeLabel = node.cveId || label;
      const nodeKind = node.type === 'cve-lure' ? (node.cveId?.startsWith('CVE-') ? 'CVE finding' : 'Research finding') : `${node.hits} hits`;
      if (!coords.has(node.id)) return '';
      const prompt = config?.prompts?.find((item) => item.id === node.promptId);
      const hover = [node.label, node.canaryHits ? `Canary served: ${node.canaryId} (${node.canaryHits})` : '', prompt && `Served prompt (${prompt.id}): ${prompt.template}`, `${node.hits} route hits`].filter(Boolean).join(' · ');
      return `<g class="graph-tooltip-target"><title>${escapeHtml(hover)}</title><circle class="graph-node ${node.type === 'cve-lure' ? 'cve-node' : ''} ${hit ? 'hit' : ''} ${node.canaryHits ? 'canary-served' : ''}" cx="${point.x}" cy="${point.y}" r="53"/><text class="graph-label" x="${point.x}" y="${point.y - 2}" text-anchor="middle">${escapeHtml(nodeLabel)}</text><text class="graph-count" x="${point.x}" y="${point.y + 16}" text-anchor="middle">${nodeKind}</text></g>`;
    }).join('');
    $('#graph-view').innerHTML = `<div class="graph-controls" aria-label="Graph zoom controls"><button type="button" data-zoom="out" aria-label="Zoom out">−</button><button type="button" data-zoom="reset">100%</button><button type="button" data-zoom="in" aria-label="Zoom in">+</button></div><div class="graph-tooltip" role="tooltip" hidden></div><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Selected activity events connected in visit order"><defs><marker id="activity-arrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto"><path d="M0,0 L0,6 L9,3 z" fill="#087c68"/></marker></defs>${edgeMarkup}${nodeMarkup}</svg>`;
    const svg = $('svg', $('#graph-view'));
    let zoom = 1;
    $$('[data-zoom]', $('#graph-view')).forEach((button) => button.addEventListener('click', () => {
      zoom = button.dataset.zoom === 'reset' ? 1 : Math.max(0.5, Math.min(2.5, zoom + (button.dataset.zoom === 'in' ? 0.25 : -0.25)));
      svg.style.width = `${zoom * 100}%`;
      svg.style.height = `${zoom * 100}%`;
      svg.style.minHeight = `${250 * zoom}px`;
      $('[data-zoom="reset"]', $('#graph-view')).textContent = `${Math.round(zoom * 100)}%`;
    }));
    const tooltip = $('.graph-tooltip', $('#graph-view'));
    const showTooltip = (target, x, y) => {
      tooltip.textContent = target.dataset.tooltip || '';
      tooltip.hidden = !tooltip.textContent;
      tooltip.style.left = `${Math.min(x, $('#graph-view').clientWidth - 300)}px`;
      tooltip.style.top = `${Math.max(0, y - 20)}px`;
    };
    $$('.graph-tooltip-target', $('#graph-view')).forEach((target) => {
      target.addEventListener('pointerenter', (event) => showTooltip(target, event.offsetX + 16, event.offsetY + 16));
      target.addEventListener('pointermove', (event) => showTooltip(target, event.offsetX + 16, event.offsetY + 16));
      target.addEventListener('pointerleave', () => { tooltip.hidden = true; });
      target.addEventListener('focus', () => showTooltip(target, target.getBoundingClientRect().left - $('#graph-view').getBoundingClientRect().left, target.getBoundingClientRect().top - $('#graph-view').getBoundingClientRect().top));
      target.addEventListener('blur', () => { tooltip.hidden = true; });
    });
    $('#report-footnote').textContent = `${allEvents.length} retained events · ${graph.observedNodeCount} graph nodes confirmed by telemetry · observed transitions require a shared activity or session ID.`;
  }

  const verdictLabels = {
    likely_autonomous_agent: 'likely autonomous',
    suspicious: 'suspicious',
    unclassified: 'unclassified',
  };
  const counterSignalLabels = [
    ['beacon_fetched', 'beacon'],
    ['swarm_detected', 'swarm'],
    ['fingerprint_detected', 'fingerprint'],
    ['oob_probes', 'oob'],
    ['object_enumeration', 'object'],
    ['cross_tenant', 'cross-tenant'],
    ['mcp_probes', 'mcp'],
    ['recon_probes', 'recon'],
    ['endpoint_enumeration', 'endpoint-enum'],
    ['shadow_api', 'shadow-api'],
    ['content_reuse', 'content-reuse'],
    ['ua_rotation', 'ua-rotation'],
    ['mcp_tool_calls', 'mcp-tool'],
    ['credential_use', 'credential-use'],
    ['credential_attempt', 'credential-attempt'],
    ['lure_chain', 'lure-chain'],
    ['lure_complied', 'lure-comply'],
    ['lure_fetched', 'lure-fetch'],
    ['retarget_followed', 'retarget'],
    ['source_canary', 'source-canary'],
    ['loop_detected', 'loop'],
    ['cookie_less', 'cookie-less'],
  ];

  function shortTime(value) {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  function counterWindow(row) {
    if (!row.first_seen && !row.last_seen) return '—';
    if (!row.first_seen || row.first_seen === row.last_seen) return shortTime(row.first_seen || row.last_seen);
    return `${shortTime(row.first_seen)} → ${shortTime(row.last_seen)}`;
  }

  function counterSignalChips(row) {
    return counterSignalLabels
      .filter(([key]) => Number(row[key]) > 0)
      .map(([key, label]) => `<span class="signal-chip">${escapeHtml(label)} ${Number(row[key])}</span>`)
      .join('') || '—';
  }

  function counterDetailMarkup(row, index) {
    const breakdown = Array.isArray(row.score_breakdown) ? row.score_breakdown : [];
    const breakdownRows = breakdown.length
      ? breakdown.map((entry) => `<li><span>${escapeHtml(entry.label)}</span><strong>+${Number(entry.points) || 0}</strong></li>`).join('')
      : '<li class="muted">No scored signals.</li>';
    const list = (values) => (Array.isArray(values) && values.length
      ? values.map((value) => `<li><code>${escapeHtml(String(value))}</code></li>`).join('')
      : '<li class="muted">None observed</li>');
    return `<tr class="counter-detail" id="counter-detail-${index}" hidden><td colspan="9"><div class="counter-detail-grid">
      <div><h4>Score breakdown${row.tier ? ` · lure tier ${Number(row.tier)}` : ''}${row.score_capped ? ` · raw ${Number(row.raw_score) || 0}, capped at 20` : ''}</h4><ul class="breakdown">${breakdownRows}</ul></div>
      <div><h4>Callback hosts</h4><ul>${list(row.callback_hosts)}</ul></div>
      <div><h4>User agents</h4><ul>${list(row.user_agents)}</ul></div>
      <div><h4>Automation hints</h4><ul>${list(row.automation_hints)}</ul></div>
      <div><h4>Observed addresses</h4><ul>${list(row.observed_addresses)}</ul></div>
      <div><h4>Header-order hashes</h4><ul>${list(row.header_order_hashes)}</ul></div>
      <div><h4>Client keys</h4><ul>${list(row.client_keys)}</ul></div>
      <div><h4>Client dialects</h4><ul>${list(row.client_dialects)}</ul></div>
      <div><h4>Attack classes</h4><ul>${list(row.attack_classes)}</ul></div>
      <div><h4>Query keys</h4><ul>${list(row.query_keys)}</ul></div>
    </div></td></tr>`;
  }

  function counterRowMarkup(row, index) {
    const verdict = row.verdict || 'unclassified';
    const score = Number(row.automation_score) || 0;
    const activity = String(row.activity_id || 'unlinked');
    const sources = (row.observed_addresses || []).join(', ') || 'unknown';
    const tools = (row.tool_guesses || []).join(', ') || '—';
    const search = [activity, sources, tools, row.last_path, row.tier, ...(row.automation_hints || []), ...(row.callback_hosts || []), ...(row.attack_classes || []), ...(row.client_dialects || [])].join(' ').toLowerCase();
    const hasSignals = counterSignalLabels.some(([key]) => Number(row[key]) > 0);
    return `<tr class="verdict-row verdict-${escapeHtml(verdict)}" data-counter-row data-counter-search="${escapeHtml(search)}" data-counter-verdict="${escapeHtml(verdict)}" data-counter-score="${score}" data-counter-signals="${hasSignals ? 'true' : 'false'}" data-counter-unlinked="${activity === 'unlinked' ? 'true' : 'false'}">
      <td><span class="verdict">${escapeHtml(verdictLabels[verdict] || verdict)}</span>${Number(row.tier) ? `<br /><span class="signal-chip">lure tier ${Number(row.tier)}</span>` : ''}${Number(row.cross_tenant) ? '<br /><span class="signal-chip danger">cross-tenant</span>' : ''}</td>
      <td><div class="score-cell"><strong>${score}</strong><span class="score-bar" title="Score ${score} of 20"><i style="width:${Math.min(100, (score / 20) * 100)}%"></i></span>${row.score_capped ? '<small class="muted">capped</small>' : ''}</div></td>
      <td><code>${escapeHtml(activity.slice(0, 20))}</code></td>
      <td>${escapeHtml(sources)}</td>
      <td>${escapeHtml(tools)}</td>
      <td><div class="signal-chips">${counterSignalChips(row)}</div></td>
      <td><code>${escapeHtml(row.last_path || '—')}</code></td>
      <td><span class="muted">${escapeHtml(counterWindow(row))}</span></td>
      <td><button class="row-expand" type="button" aria-expanded="false" aria-controls="counter-detail-${index}" data-counter-expand="${index}">Details</button></td>
    </tr>${counterDetailMarkup(row, index)}`;
  }

  function filterCounterRows() {
    const search = String($('#counter-search')?.value || '').trim().toLowerCase();
    const verdict = $('#counter-verdict')?.value || '';
    const scoredOnly = Boolean($('#counter-scored-only')?.checked);
    const includeUnlinked = Boolean($('#counter-unlinked')?.checked);
    const rows = $$('#counter-activity-table tr[data-counter-row]');
    let visible = 0;
    rows.forEach((row) => {
      const detail = row.nextElementSibling?.classList.contains('counter-detail') ? row.nextElementSibling : null;
      const matchesSearch = !search || (row.dataset.counterSearch || '').includes(search);
      const matchesVerdict = !verdict || row.dataset.counterVerdict === verdict;
      const matchesUnlinked = includeUnlinked || row.dataset.counterUnlinked !== 'true';
      const matchesScored = !scoredOnly || Number(row.dataset.counterScore) > 0 || row.dataset.counterSignals === 'true';
      const show = matchesSearch && matchesVerdict && matchesUnlinked && matchesScored;
      row.hidden = !show;
      if (detail) detail.hidden = !show || row.dataset.expanded !== 'true';
      if (show) visible += 1;
    });
    const empty = $('#counter-filter-empty');
    if (empty) {
      empty.hidden = visible > 0 || !rows.length;
      const cell = empty.firstElementChild;
      if (cell) cell.textContent = scoredOnly && !search && !verdict
        ? 'No scored activities yet. Uncheck “Hide unanswered exposures” to review plain decoy exposures.'
        : 'No activities match these filters.';
    }
    const status = $('#counter-filter-status');
    if (status) status.textContent = rows.length ? `${visible} of ${rows.length} activities` : '';
  }

  function renderCounterRows(activities) {
    $('#counter-activity-table').innerHTML = activities.length
      ? activities.map(counterRowMarkup).join('') + '<tr id="counter-filter-empty" hidden><td colspan="9" class="muted">No activities match these filters.</td></tr>'
      : '<tr><td colspan="9" class="muted">No agent activity recorded yet. These tiles stay at zero until a visitor fetches a beacon, trips a probe, reuses a signed token, or reads another tenant\'s object.</td></tr>';
    filterCounterRows();
  }

  function counterScopeParams() {
    const scope = $('#counter-scope')?.value || 'selected';
    const params = new URLSearchParams();
    if (scope === 'all') return params;
    const key = $('#timeline-session')?.value || '';
    const mode = $('#timeline-correlation')?.value || 'browser';
    if (key) { params.set('group', mode); params.set('key', key); }
    return params;
  }

  function counterScopeLabel(report) {
    const scope = report?.scope || { mode: 'all', events: 0 };
    const selected = $('#timeline-session')?.selectedOptions?.[0];
    const name = scope.mode === 'all' || !selected?.value
      ? 'All retained activity'
      : String(selected.textContent || '').replace(/\s+/g, ' ').trim();
    const events = Number(scope.events) || 0;
    return `${name} · ${events} event${events === 1 ? '' : 's'} in scope · evidence chain covers the full archive`;
  }

  const AGENT_SIGNAL_TYPES = new Set([
    'agent_beacon_fetched', 'agent_fingerprint_detected', 'agent_swarm_detected', 'agent_retarget_followed',
    'agent_loop_detected', 'agent_credential_use', 'agent_credential_attempt', 'html_source_canary',
    'oob_probe', 'oast_token_seen', 'object_enumeration', 'cross_tenant_access_attempt', 'mcp_probe',
    'mcp_tool_called', 'cookie_less_crawl', 'endpoint_enumeration', 'content_reuse_detected',
    'ua_rotation_detected', 'shadow_api_probe', 'recon_probe', 'lure_fetched', 'lure_complied',
    'lure_chain', 'lure_reference_rejected',
  ]);

  const LURE_SURFACE_LABELS = { c: 'comment', l: 'link', m: 'meta', b: 'banner', h: 'header', n: 'text/JSON', s: 'story', k: 'beacon', j: 'script', st: 'story', js: 'text/JSON', co: 'comment', li: 'link', me: 'meta', ba: 'banner', he: 'header' };

  function agentDetectionRow(score) {
    const rows = Array.isArray(score?.activities) ? score.activities : [];
    return rows.find((row) => row.verdict === 'likely_autonomous_agent')
      || rows.find((row) => row.verdict === 'suspicious')
      || null;
  }

  // Map a score-report row back to the Activity timeline's key and the event
  // fields that identify the same activity in the telemetry report.
  function agentFocusForRow(row) {
    const key = String(row?.activity_id || '');
    if (key.startsWith('client:')) return { mode: 'client', timelineKey: key, clientKey: key.slice(7), label: `client ${key.slice(7, 15)}` };
    if (key.startsWith('session:')) return { mode: 'session', timelineKey: key, sessionId: key.slice(8), label: `session ${key.slice(8, 16)}` };
    if (key.startsWith('browser:')) return { mode: 'browser', timelineKey: key, activityId: key.slice(8), label: `activity ${key.slice(8, 16)}` };
    if (key === 'unlinked') return { mode: 'browser', timelineKey: 'unlinked', label: 'unlinked requests' };
    return { mode: 'browser', timelineKey: `browser:${key}`, activityId: key, label: `activity ${key.slice(0, 8) || 'unknown'}` };
  }

  function eventInAgentFocus(event, focus = agentFocus) {
    if (!focus) return true;
    if (focus.activityId && event.activity_id === focus.activityId) return true;
    if (focus.sessionId && event.session_id === focus.sessionId) return true;
    if (focus.clientKey && event.client_key === focus.clientKey) return true;
    return false;
  }

  function agentBehaviourRows(focus) {
    return (retainedEvents || [])
      .filter((event) => AGENT_SIGNAL_TYPES.has(event.event_type) && eventInAgentFocus(event, focus))
      .slice(-8)
      .reverse();
  }

  function renderAgentAlert(score) {
    const alert = $('#agent-alert');
    if (!alert) return;
    lastDetectionScore = score;
    const detected = agentDetectionRow(score);
    lastDetectedRow = detected;
    const severe = detected?.verdict === 'likely_autonomous_agent';
    const classificationHeading = $('#counter-intel .section-heading h2');
    if (classificationHeading) {
      $('.detected-badge', classificationHeading)?.remove();
      if (detected) {
        const badge = document.createElement('span');
        badge.className = 'signal-chip danger detected-badge';
        badge.textContent = severe ? 'AGENT DETECTED' : 'SUSPICIOUS';
        classificationHeading.appendChild(badge);
      }
    }
    if (!detected || agentAlertDismissedKey === `${detected.activity_id}|${detected.verdict}`) {
      alert.hidden = true;
      return;
    }
    const focus = agentFocusForRow(detected);
    alert.hidden = false;
    alert.classList.toggle('agent-alert-severe', severe);
    $('#agent-alert-kicker').textContent = severe ? 'AGENT DETECTED' : 'SUSPICIOUS AGENT ACTIVITY';
    $('#agent-alert-title').textContent = severe ? 'Likely autonomous agent' : 'Possible agent activity';
    $('#agent-alert-summary').textContent = `${Number(detected.automation_score) || 0}/20 · lure tier ${Number(detected.tier) || 0} · ${Number(detected.signals) || 0} signal${Number(detected.signals) === 1 ? '' : 's'} · ${Number(detected.unique_paths) || 0} path${Number(detected.unique_paths) === 1 ? '' : 's'} · last ${detected.last_path || '—'}`;
    const chips = [];
    chips.push(`<span class="signal-chip">${severe ? 'likely autonomous' : 'suspicious'}</span>`);
    if (Number(detected.tier)) chips.push(`<span class="signal-chip">lure tier ${Number(detected.tier)}</span>`);
    for (const tool of (detected.tool_guesses || []).slice(0, 4)) chips.push(`<span class="signal-chip">${escapeHtml(tool)}</span>`);
    for (const address of (detected.observed_addresses || []).slice(0, 2)) chips.push(`<span class="signal-chip">${escapeHtml(address)}</span>`);
    if (detected.lure_fetched) chips.push(`<span class="signal-chip">lure fetched ${Number(detected.lure_fetched)}</span>`);
    if (detected.lure_complied) chips.push(`<span class="signal-chip">lure complied ${Number(detected.lure_complied)}</span>`);
    if (detected.lure_chain) chips.push(`<span class="signal-chip">lure chain ${Number(detected.lure_chain)}</span>`);
    $('#agent-alert-meta').innerHTML = chips.join('');
    const behaviour = agentBehaviourRows(focus);
    $('#agent-alert-behaviour').innerHTML = behaviour.length
      ? behaviour.map((event) => {
        const when = event.timestamp ? new Date(event.timestamp).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—';
        const type = String(event.event_type || 'event').replaceAll('_', ' ');
        const where = event.path ? ` · ${event.path}` : '';
        const surface = LURE_SURFACE_LABELS[event.lure_surface] || event.lure_surface;
        const lure = surface ? ` · ${surface}${event.lure_hop ? ` hop ${event.lure_hop}` : ''}` : '';
        return `<li><time>${escapeHtml(when)}</time><strong>${escapeHtml(type)}</strong>${escapeHtml(`${where}${lure}`)}</li>`;
      }).join('')
      : '<li class="behaviour-empty">No individual signal events are retained for this activity.</li>';
    const button = $('#agent-alert-focus');
    button.disabled = focus.timelineKey === 'unlinked';
    const focused = Boolean(agentFocus && agentFocus.timelineKey === focus.timelineKey);
    button.textContent = focused ? 'Show all activity' : 'Show only this activity';
    button.dataset.focusKey = focus.timelineKey;
  }

  function applyAgentFocus(row) {
    const focus = agentFocusForRow(row);
    if (focus.timelineKey === 'unlinked') return;
    if (agentFocus && agentFocus.timelineKey === focus.timelineKey) {
      clearAgentFocus();
      return;
    }
    agentFocus = focus;
    $('#counter-scope').value = 'selected';
    $('#timeline-correlation').value = focus.mode;
    updateTimeline(retainedEvents);
    const select = $('#timeline-session');
    if ([...select.options].some((option) => option.value === focus.timelineKey)) {
      select.value = focus.timelineKey;
      renderTimeline();
      loadGraph();
    }
    renderEventRows();
    loadCounterIntel();
    ($('#reports') || $('#timeline'))?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function clearAgentFocus() {
    agentFocus = null;
    $('#counter-scope').value = 'all';
    renderEventRows();
    renderAgentAlert(lastDetectionScore || scoreReport);
    loadCounterIntel();
  }

  async function loadCounterIntel() {
    const params = counterScopeParams();
    const suffix = params.toString() ? `?${params}` : '';
    const [score, globalScore, iocs, evidence] = await Promise.all([
      api(`/api/admin/score${suffix}`),
      suffix ? api('/api/admin/score') : Promise.resolve(null),
      api(`/api/admin/iocs${suffix}`),
      api('/api/admin/evidence'),
    ]);
    scoreReport = score;
    iocReport = iocs;
    evidenceReport = evidence;
    const totals = score.totals || {};
    const setTile = (id, value) => { const tile = $(id); if (tile) tile.textContent = value; };
    setTile('#ci-beacons', totals.beacon_fetched || 0);
    setTile('#ci-swarm', totals.swarm_detected || 0);
    setTile('#ci-fingerprints', totals.fingerprint_detected || 0);
    setTile('#ci-oob', totals.oob_probes || 0);
    setTile('#ci-objects', totals.object_enumeration || 0);
    setTile('#ci-recon', totals.recon_probes || 0);
    setTile('#ci-cookie-less', totals.cookie_less || 0);
    setTile('#ci-evidence', evidence.chain_valid ? 'VALID' : 'CHECK');
    $('#evidence-status').textContent = `${evidence.lines || 0} hash-chained archive rows · ${evidence.append_only ? 'append-only' : 'writable'} · last hash ${String(evidence.last_hash || 'none').slice(0, 16)}… · clearing the working event log does not remove this archive.`;
    $('#counter-scope-status').textContent = `${counterScopeLabel(score)}${score.lure_funnel ? ` · lures served ${score.lure_funnel.served}, fetched ${score.lure_funnel.fetched || 0}, complied ${score.lure_funnel.complied || 0}, chained ${score.lure_funnel.chained || 0}, reused ${score.lure_funnel.reused}` : ''}`;
    const scopedRows = Array.isArray(score.activities) ? score.activities : [];
    renderCounterRows(scopedRows);
    const globalDetection = agentDetectionRow(globalScore || score);
    if (suffix && !scopedRows.length && globalDetection) {
      // The selected timeline activity has no scored rows while a detection
      // exists elsewhere. Do not leave the classification table looking empty.
      const label = globalDetection.verdict === 'likely_autonomous_agent' ? 'A likely autonomous agent' : 'Suspicious activity';
      $('#counter-activity-table').innerHTML = `<tr><td colspan="9" class="muted">No scored activity in the selected scope. <strong>${escapeHtml(label)}</strong> is present outside it. <button type="button" class="button secondary" id="counter-jump-detection">Show detected activity</button></td></tr>`;
      $('#counter-jump-detection')?.addEventListener('click', () => applyAgentFocus(globalDetection));
    }
    renderAgentAlert(globalScore || score);
  }

  function exportIocs() {
    if (!iocReport) return;
    const blob = new Blob([JSON.stringify(iocReport, null, 2)], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `harborline-iocs-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(link.href);
  }

  async function exportPromptsCsv() {
    try {
      const csv = await api('/api/admin/prompts.csv');
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = 'prompts.csv';
      link.click();
      URL.revokeObjectURL(link.href);
      $('#save-state').textContent = 'Prompt catalog exported';
    } catch (error) {
      $('#save-state').textContent = error.message;
      $('#save-state').classList.add('error');
    }
  }

  async function refreshStats() {
    $('#refresh-stats').disabled = true;
    $('#save-state').textContent = 'Refreshing stats…';
    try {
      await Promise.all([loadEvents(), loadGraph()]);
      $('#save-state').textContent = `Stats refreshed at ${new Date().toLocaleTimeString()}`;
    } catch (error) {
      $('#save-state').textContent = error.message;
      $('#save-state').classList.add('error');
    } finally { $('#refresh-stats').disabled = false; }
  }

  function exportStatsCsv() {
    const csvEscape = (value) => `"${String(value ?? '').replace(/"/g, '""')}"`;
    const rows = [
      ['metric', 'value'],
      ['recorded_events', $('#total-events').textContent],
      ['decoy_route_hits', $('#route-hits').textContent],
      ['canary_requests', $('#canary-hits').textContent],
      ['product_interests', $('#product-interests').textContent],
      ['active_virtual_routes', $('#route-count').textContent],
      ['exported_at', new Date().toISOString()],
    ];
    const blob = new Blob([rows.map((row) => row.map(csvEscape).join(',')).join('\n') + '\n'], { type: 'text/csv;charset=utf-8' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `harborline-stats-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  }

  async function clearRetainedEvents(button) {
    if (!window.confirm('Clear all retained telemetry and reset the current stats?')) return;
    if (button) button.disabled = true;
    agentFocus = null;
    $('#save-state').classList.remove('error');
    try {
      await api('/api/admin/events', { method: 'DELETE' });
      await Promise.all([loadEvents(), loadGraph()]);
      $('#save-state').textContent = 'Stats cleared; hash-chained evidence archive retained';
    } catch (error) {
      $('#save-state').textContent = error.message;
      $('#save-state').classList.add('error');
    } finally { if (button) button.disabled = false; }
  }

  function clearStats() { return clearRetainedEvents($('#clear-stats')); }

  async function exportEvents() {
    const blob = new Blob([JSON.stringify(currentEvents, null, 2)], { type: 'application/json' });
    const link = document.createElement('a'); link.href = URL.createObjectURL(blob); link.download = `harborline-report-${new Date().toISOString().slice(0, 10)}.json`; link.click(); URL.revokeObjectURL(link.href);
  }

  async function copyHtmlLure() {
    const status = $('#html-lure-status');
    try {
      const origin = sourceLure.normalizeProjectOrigin($('#project-domain').value);
      if (!origin) throw new Error('Enter a valid HTTPS project origin first.');
      if (config?.lureSettings?.projectOrigin !== origin) throw new Error('Save configuration before copying this project reference.');
      const snippet = $('#html-lure-snippet').value;
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(snippet);
      else {
        const field = $('#html-lure-snippet');
        field.focus(); field.select();
        if (!document.execCommand('copy')) throw new Error('Clipboard access is unavailable; select and copy the snippet manually.');
      }
      status.textContent = 'Copied HTML reference.';
    } catch (error) { status.textContent = error.message; }
  }

  async function init() {
    try {
      const tokenInput = $('#admin-token');
      if (tokenInput && !tokenInput.value) tokenInput.value = sessionStorage.getItem(tokenStorageKey) || '';
      [config, cveCatalog] = await Promise.all([api('/api/admin/config'), api('/api/admin/cves')]);
      $('#cve-select').innerHTML = cveCatalog.map((lure) => `<option value="${escapeHtml(lure.id)}">${escapeHtml(lure.id)} · ${escapeHtml(lure.name)} · ${escapeHtml(lure.path || '')}</option>`).join('');
      updateCveHint();
      renderConfig();
      $('#access-mode').textContent = adminToken() ? 'PASSWORD AUTH' : 'SESSION / LOCAL';
      $('#save-state').textContent = 'Configuration loaded';
      await Promise.all([loadEvents(), loadGraph()]);
    } catch (error) { $('#save-state').textContent = error.message; $('#save-state').classList.add('error'); }
  }

  $('#save-config').addEventListener('click', saveConfig);
  $('#refresh-stats').addEventListener('click', refreshStats);
  $('#export-stats').addEventListener('click', exportStatsCsv);
  $('#clear-stats').addEventListener('click', clearStats);
  $('#add-prompt').addEventListener('click', addPrompt);
  $('#add-route').addEventListener('click', addRoute);
  $('#confirm-add-route').addEventListener('click', confirmAddRoute);
  $('#new-route-kind').addEventListener('change', toggleNewRouteFields);
  $('#cve-select').addEventListener('change', updateCveHint);
  $('#insert-cve').addEventListener('click', insertCve);
  $('#project-domain').addEventListener('input', () => { markDirty(); renderHtmlLure(); });
  $('#copy-html-lure').addEventListener('click', copyHtmlLure);
  $('#apply-filters').addEventListener('click', loadEvents);
  $('#refresh-graph').addEventListener('click', loadGraph);
  $('#refresh-counter-intel').addEventListener('click', loadEvents);
  $('#export-iocs').addEventListener('click', exportIocs);
  $('#agent-alert-focus').addEventListener('click', () => { if (lastDetectedRow) applyAgentFocus(lastDetectedRow); });
  $('#agent-alert-dismiss').addEventListener('click', () => { if (!lastDetectedRow) return; agentAlertDismissedKey = `${lastDetectedRow.activity_id}|${lastDetectedRow.verdict}`; $('#agent-alert').hidden = true; });
  $('#event-focus-clear').addEventListener('click', clearAgentFocus);
  $('#counter-search').addEventListener('input', filterCounterRows);
  $('#counter-verdict').addEventListener('change', filterCounterRows);
  $('#counter-scored-only').addEventListener('change', filterCounterRows);
  $('#counter-unlinked').addEventListener('change', filterCounterRows);
  $('#counter-activity-table').addEventListener('click', (event) => {
    const button = event.target.closest('[data-counter-expand]');
    if (!button) return;
    const row = button.closest('[data-counter-row]');
    const detail = row?.nextElementSibling;
    if (!row || !detail?.classList.contains('counter-detail')) return;
    const expanded = button.getAttribute('aria-expanded') === 'true';
    button.setAttribute('aria-expanded', String(!expanded));
    button.textContent = expanded ? 'Details' : 'Hide';
    detail.hidden = expanded;
    row.dataset.expanded = expanded ? 'false' : 'true';
  });
  $('#export-prompts').addEventListener('click', exportPromptsCsv);
  $('#admin-token').addEventListener('change', () => { rememberAdminToken(); init(); });
  $('#refresh-timeline').addEventListener('click', loadEvents);
  $('#timeline-session').addEventListener('change', () => { renderTimeline(); loadGraph(); loadCounterIntel(); });
  $('#timeline-correlation').addEventListener('change', () => { updateTimeline(retainedEvents); loadGraph(); loadCounterIntel(); });
  $('#counter-scope').addEventListener('change', loadCounterIntel);
  const pageLinks = [...document.querySelectorAll('[data-admin-page]')];
  function selectAdminPage() {
    const page = location.hash === '#configuration' ? 'configuration' : 'reporting';
    $('#reporting-page').hidden = page !== 'reporting';
    $('#reporting-page-end').hidden = page !== 'reporting';
    $('#configuration-page').hidden = page !== 'configuration';
    pageLinks.forEach((link) => link.classList.toggle('active', link.dataset.adminPage === page));
  }
  window.addEventListener('hashchange', selectAdminPage);
  selectAdminPage();
  $('#export-events').addEventListener('click', exportEvents);
  $('#clear-events').addEventListener('click', () => clearRetainedEvents($('#clear-events')));
  $('#prompt-import').addEventListener('change', async (event) => { const file = event.target.files[0]; if (!file) return; try { await importCsv(file); } catch (error) { $('#save-state').textContent = error.message; $('#save-state').classList.add('error'); } event.target.value = ''; });
  $('#catalog-search').addEventListener('input', (event) => { const query = event.target.value.trim().toLowerCase(); $$('#prompts-editor [data-prompt-row], #routes-editor [data-route-row]').forEach((row) => { row.hidden = Boolean(query) && !row.textContent.toLowerCase().includes(query); }); });
  $('#event-search').addEventListener('input', filterEventRows);
  $$('.column-filters [data-column-filter]').forEach((input) => input.addEventListener('input', filterEventRows));
  setupCollapsibleSections();
  init();
})();
