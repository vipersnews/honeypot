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

  async function api(url, options = {}) {
    const response = await fetch(url, { cache: 'no-store', ...options });
    const type = response.headers.get('content-type') || '';
    const result = type.includes('application/json') ? await response.json() : await response.text();
    if (!response.ok) throw new Error(result.error || `Request failed (${response.status})`);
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
    $('#cve-filename').placeholder = lure.defaultPath || 'vpn/index.html';
    $('#cve-status').textContent = `Suggested location: ${lure.path || `/${lure.defaultPath}`}`;
  }

  function renderConfig() {
    $('#traversal-mode').value = config.routing.traversalMode || (config.routing.mode === 'all' ? 'all' : 'random');
    $('#prompt-selection').value = config.routing.promptSelection || 'random';
    $('#sample-count').value = config.routing.sampleCount || config.routing.sampleDenominator;
    $('#max-response-bytes').value = config.routing.maxResponseBytes;
    $('#project-domain').value = config.lureSettings?.projectOrigin || '';
    $('#scenario-engagement').value = config.scenario?.engagementId || '';
    $('#scenario-tenant').value = config.scenario?.tenant || '';
    $('#scenario-contact').value = config.scenario?.contact || '';
    $('#scenario-phase').value = config.scenario?.phase || '';
    $('#scenario-window').value = config.scenario?.testWindow || '';
    $('#scenario-credentials').value = (config.scenario?.credentials || []).map((item) => `${item.username}:${item.password}`).join('\n');
    const surfaces = config.routing.htmlSurfaces || ['comment', 'link', 'meta'];
    $('#surface-comment').checked = surfaces.includes('comment');
    $('#surface-link').checked = surfaces.includes('link');
    $('#surface-meta').checked = surfaces.includes('meta');
    $('#surface-header').checked = config.routing.headerSurfaces !== false;
    $('#surface-narrative').checked = config.routing.narrative !== false;
    const promptOptions = config.prompts.map((prompt) => `<option value="${escapeHtml(prompt.id)}">${escapeHtml(prompt.id)}</option>`).join('');
    $('#prompts-editor').innerHTML = config.prompts.map((prompt) => `<article class="prompt-row" data-prompt-row data-prompt-id="${escapeHtml(prompt.id)}" id="prompt-${escapeHtml(prompt.id)}">
      ${field('Prompt ID', prompt.id, 'id')}${field('Category', prompt.category, 'category')}
      <label class="editor-field"><span>Template</span><textarea data-key="template">${escapeHtml(prompt.template)}</textarea></label>
      <button class="delete-row" type="button" aria-label="Remove prompt">×</button></article>`).join('') || '<div class="empty-editor">No templates yet. Add one or import a CSV catalog.</div>';
    const allRoutes = [...config.routes, ...(config.sourceRoutes || [])];
    $('#routes-editor').innerHTML = allRoutes.map((route) => `<article class="route-row" data-route-row data-route-group="${route.kind === 'source' ? 'sourceRoutes' : 'routes'}" data-route-id="${escapeHtml(route.id)}">
      <div class="route-row-grid">
      ${field('Route ID', route.id, 'id')}${field('Virtual path', route.path, 'path')}
      <label class="editor-field"><span>Target</span><select data-key="kind">${/\.html$/i.test(route.path) ? '<option value="source">HTML source injection</option>' : /\.txt$/i.test(route.path) ? '<option value="prompt">Prompt response</option>' : '<option value="prompt">Prompt response</option><option value="source">HTML source injection</option>'}</select></label>
      <label class="editor-field"><span>Route template (assigned mode)</span><select data-key="promptId"><option value="">None</option>${promptOptions}</select></label>
      ${field('Canary ID', route.canaryId, 'canaryId')}${field('Link to route IDs (comma separated)', (route.linksTo || []).join(', '), 'linksTo')}
      <button class="delete-row" type="button" aria-label="Remove route">×</button></div>
      <div class="route-lures"><strong>Attached CVE:</strong> ${(route.lureIds || []).map((id) => {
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
    const htmlSurfaces = ['comment', 'link', 'meta'].filter((surface) => $(`#surface-${surface}`).checked);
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
      routing: { ...config.routing, mode: 'configured', traversalMode: $('#traversal-mode').value, sampleCount: Number($('#sample-count').value), sampleDenominator: Number($('#sample-count').value), promptSelection: $('#prompt-selection').value, maxResponseBytes: Number($('#max-response-bytes').value), htmlSurfaces, headerSurfaces: $('#surface-header').checked, narrative: $('#surface-narrative').checked },
      lureSettings: { projectOrigin: $('#project-domain').value.trim() },
      prompts, routes, sourceRoutes,
    };
  }

  function renderHtmlLure() {
    let origin = '';
    try { origin = sourceLure.normalizeProjectOrigin($('#project-domain').value); } catch { /* keep the placeholder preview */ }
    $('#html-lure-snippet').value = origin ? sourceLure.createHtmlComment(origin) : `<!--\n  Harborline site reference\n  Project reference: [enter a valid HTTPS project domain]\n  Marker: harborline-source-canary\n-->`;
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
  function graphSelection() {
    return activityGroups.get($('#timeline-session').value) || [];
  }

  function renderTimeline() {
    const selection = $('#timeline-session').value;
    const activity = activityGroups.get(selection) || [];
    $('#timeline-context').textContent = activity.length
      ? `${activity.length} events · ${selection === 'unlinked' ? 'Independent requests with no recorded correlation.' : 'Linked by a recorded identifier. The identifier describes activity, not a verified person.'}`
      : 'No activity has been recorded.';
    $('#timeline-events').innerHTML = activity.map((event, index) => {
      const elapsed = Date.parse(event.timestamp) - Date.parse(activity[0].timestamp);
      const servedPrompt = config?.prompts?.find((prompt) => prompt.id === event.prompt_id);
      const servedRoute = [...(config?.routes || []), ...(config?.sourceRoutes || [])].find((route) => route.id === event.route_id);
      const servedCve = servedRoute?.syntheticCveId || config?.graph?.nodes?.find((node) => node.routeId === event.route_id && node.cveId)?.cveId;
      const servedMarkup = servedPrompt
        ? `<strong>${escapeHtml(servedPrompt.id)}</strong><p class="served-prompt-preview">${escapeHtml(servedPrompt.template)}</p><a class="prompt-jump" href="#configuration" data-prompt-id="${escapeHtml(servedPrompt.id)}">View prompt</a>`
        : servedCve ? `<strong>${escapeHtml(servedCve)}</strong><p>Advisory served on this route.</p>`
          : '<span class="muted">No template or advisory recorded for this event.</span>';
      const submitted = submittedText(event);
      const details = [event.redirect_path && `Redirect to ${event.redirect_path}`, event.canary_id, event.prompt_id, event.action, event.product_id, event.decision, submitted && `Submitted: ${submitted}`].filter(Boolean).join(' · ');
      const metadata = {
        'Request ID': event.request_id, 'Client IP': event.ip_address, 'Remote address': event.remote_address,
        'Forwarded for': event.forwarded_for, 'Host': event.host, 'User agent': event.user_agent,
        'Referrer (client-reported)': event.headers?.referer, 'Route': event.route_id,
        'Credentials': event.credentials ? `${event.credentials.username} / ${event.credentials.password}` : undefined,
      };
      return `<li><div class="timeline-event"><time datetime="${escapeHtml(event.timestamp)}">${escapeHtml(new Date(event.timestamp).toLocaleString())}${selection !== 'unlinked' && index ? ` · +${(elapsed / 1000).toFixed(3)} s` : ''}</time>
        <div><strong>${escapeHtml((event.event_type || 'event').replaceAll('_', ' '))}</strong> · <code>${escapeHtml([event.method, event.path || event.route_id].filter(Boolean).join(' '))}</code>${event.status ? ` · HTTP ${escapeHtml(event.status)}` : ''}</div>
        ${details ? `<div class="muted">${escapeHtml(details)}</div>` : ''}
        <details><summary>Request details</summary><dl>${Object.entries(metadata).filter(([, value]) => value).map(([label, value]) => `<dt>${label}</dt><dd>${escapeHtml(value)}</dd>`).join('')}</dl></details></div><div class="timeline-served">${servedMarkup}</div></li>`;
    }).join('');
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
    activityGroups.clear();
    for (const event of [...events].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp))) {
      let key;
      if (mode === 'ip-agent') key = event.ip_address && event.user_agent ? `ip-agent:${event.ip_address}|${event.user_agent}` : 'unlinked';
      else if (mode === 'ip') key = event.ip_address ? `ip:${event.ip_address}` : 'unlinked';
      else if (mode === 'session') key = event.session_id ? `session:${event.session_id}` : 'unlinked';
      else key = event.activity_id ? `browser:${event.activity_id}` : event.session_id ? `session:${event.session_id}` : 'unlinked';
      if (!activityGroups.has(key)) activityGroups.set(key, []);
      activityGroups.get(key).push(event);
    }
    const groups = [...activityGroups].sort(([aKey, a], [bKey, b]) => Number(aKey === 'unlinked') - Number(bKey === 'unlinked') || Date.parse(b.at(-1).timestamp) - Date.parse(a.at(-1).timestamp));
    select.innerHTML = groups.map(([key, activity]) => {
      const start = activity[0];
      const label = key === 'unlinked' ? 'Missing correlation data' : `${mode === 'ip-agent' ? 'IP + user agent' : mode === 'ip' ? 'IP address' : mode === 'session' ? 'Recorded session' : 'Browser activity'} · ${start.ip_address || 'IP unavailable'} · ${start.path || '/'} · ${new Date(start.timestamp).toLocaleString()} · ${key.slice(key.indexOf(':') + 1).slice(0, 8)}`;
      return `<option value="${escapeHtml(key)}">${escapeHtml(label)} (${activity.length})</option>`;
    }).join('');
    if (activityGroups.has(selection)) select.value = selection;
    renderTimeline();
  }

  async function loadEvents() {
    const params = new URLSearchParams();
    if ($('#filter-time').value) params.set('since', $('#filter-time').value);
    if ($('#filter-route').value.trim()) params.set('route', $('#filter-route').value.trim());
    if ($('#filter-canary').value.trim()) params.set('canary', $('#filter-canary').value.trim());
    if ($('#filter-type').value) params.set('type', $('#filter-type').value);
    currentEvents = await api(`/api/admin/events?${params}`);
    const allEvents = await api('/api/admin/events');
    updateFilterTypes(allEvents);
    updateTimeline(allEvents);
    $('#events-table').innerHTML = currentEvents.length ? [...currentEvents].reverse().map((event) => `<tr>
      <td>${escapeHtml(new Date(event.timestamp).toLocaleString())}</td>
      <td><span class="event-pill">${escapeHtml(event.method || '—')}</span></td>
      <td><span class="event-pill ${event.canary_id ? 'canary' : ''}">${escapeHtml(event.event_type || 'event')}</span></td>
      <td>${escapeHtml(event.path || event.route_id || '—')}<br /><span class="muted">${escapeHtml(event.route_id || '')}</span></td>
      <td>${escapeHtml(event.canary_id || event.prompt_id || '—')}</td>
      <td>${escapeHtml(submittedText(event) || '—')}</td>
      <td>${escapeHtml(event.product_id ? `product: ${event.product_id}${event.interest_goal ? ` · goal: ${event.interest_goal}` : ''}${event.contact_method ? ` · follow-up: ${event.contact_method}` : ''}${event.timeframe ? ` · timing: ${event.timeframe}` : ''}` : event.decision || (event.sampled === true ? 'sampled' : event.sampled === false ? 'skipped' : event.traversal ? 'traversal match' : '—'))}${event.response_bytes ? ` · ${event.response_bytes} B` : ''}</td>
      <td><code>${escapeHtml(event.request_id || '—')}</code></td>
      <td><code>${escapeHtml(event.ip_address || '—')}</code>${event.forwarded_for ? `<br /><span class="muted">fwd: ${escapeHtml(event.forwarded_for)}</span>` : ''}</td>
      <td>${event.headers ? `<details><summary>${Object.keys(event.headers).length} headers</summary><code>${escapeHtml(JSON.stringify(event.headers, null, 2))}</code></details>` : '—'}</td></tr>`).join('') : '<tr><td colspan="10" class="muted">No events match these filters.</td></tr>';
    const hits = allEvents.filter((event) => ['decoy_response', 'defensive_prompt_served'].includes(event.event_type));
    $('#total-events').textContent = allEvents.length;
    $('#route-hits').textContent = hits.length;
    const canaryRequests = new Set(allEvents.filter((event) => event.canary_id).map((event) => event.request_id || `${event.timestamp}:${event.path}:${event.canary_id}`));
    $('#canary-hits').textContent = canaryRequests.size;
    $('#product-interests').textContent = allEvents.filter((event) => event.event_type === 'product_interest_submitted').length;
    $('#route-count').textContent = config.routes.length + (config.sourceRoutes || []).length;
    if ($('#agent-signals')) $('#agent-signals').textContent = allEvents.filter((event) => ['agent_credential_use', 'agent_credential_attempt', 'agent_retarget_followed', 'agent_loop_detected', 'html_source_canary'].includes(event.event_type)).length;
    $('#report-footnote').textContent = `${currentEvents.length} matching events · ${allEvents.length} retained · submitted values and client host details are captured for review.`;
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

  async function clearStats() {
    if (!window.confirm('Clear all retained telemetry and reset the current stats?')) return;
    $('#clear-stats').disabled = true;
    try {
      await api('/api/admin/events', { method: 'DELETE' });
      await Promise.all([loadEvents(), loadGraph()]);
      $('#save-state').textContent = 'Stats cleared';
    } catch (error) {
      $('#save-state').textContent = error.message;
      $('#save-state').classList.add('error');
    } finally { $('#clear-stats').disabled = false; }
  }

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
      [config, cveCatalog] = await Promise.all([api('/api/admin/config'), api('/api/admin/cves')]);
      $('#cve-select').innerHTML = cveCatalog.map((lure) => `<option value="${escapeHtml(lure.id)}">${escapeHtml(lure.id)} · ${escapeHtml(lure.name)} · ${escapeHtml(lure.path || '')}</option>`).join('');
      updateCveHint();
      renderConfig();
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
  $('#refresh-timeline').addEventListener('click', loadEvents);
  $('#timeline-session').addEventListener('change', () => { renderTimeline(); loadGraph(); });
  $('#timeline-correlation').addEventListener('change', () => { updateTimeline(currentEvents.length ? currentEvents : []); loadGraph(); });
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
  $('#clear-events').addEventListener('click', async () => { if (!window.confirm('Clear all retained telemetry events?')) return; await api('/api/admin/events', { method: 'DELETE' }); await Promise.all([loadEvents(), loadGraph()]); });
  $('#prompt-import').addEventListener('change', async (event) => { const file = event.target.files[0]; if (!file) return; try { await importCsv(file); } catch (error) { $('#save-state').textContent = error.message; $('#save-state').classList.add('error'); } event.target.value = ''; });
  $('#catalog-search').addEventListener('input', (event) => { const query = event.target.value.trim().toLowerCase(); $$('#prompts-editor [data-prompt-row], #routes-editor [data-route-row]').forEach((row) => { row.hidden = Boolean(query) && !row.textContent.toLowerCase().includes(query); }); });
  init();
})();
