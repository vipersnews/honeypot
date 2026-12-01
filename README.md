# Harborline defensive honeypot

Harborline is a local, fictional online-banking-style decoy for authorized defensive testing of automated agents and browser frameworks. It serves synthetic UI content, virtual prompt canaries, inert source-map lures, and bounded telemetry. It does not implement real banking behavior or credential handling.

## Safety and privacy model

- Use only against infrastructure you own or are explicitly authorized to assess.
- The standalone server binds to `127.0.0.1` by default.
- Submitted login values are discarded. Only field lengths, timing, a boolean trap-field signal, coarse agent signals, and interaction metadata are recorded.
- Request-derived telemetry includes the peer IP address and a bounded header map; credential-bearing headers such as `cookie`, `authorization`, and API keys are redacted.
- Synthetic accounts, transactions, and security settings are read-only. Mutation-shaped mock routes return `405`.
- Virtual decoy responses are generated from configuration and never read from the host filesystem.
- Traversal-shaped paths are canonicalized and matched against virtual routes; source files outside the public allowlist are not exposed.
- Telemetry is retained for 24 hours by default, capped at 5,000 in-memory events, and can be disabled with `TELEMETRY_RECORDING=off`.
- The admin API and admin assets are available only to loopback clients.
- CVE/technique entries are metadata-only indicators. No exploit behavior or exploit instructions are served.

## Run locally

```bash
node server.js
```

Open:

- [Simulation](http://127.0.0.1:4173/) — synthetic banking-style UI.
- [Admin console](http://127.0.0.1:4173/admin) — local configuration and telemetry console.

Environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `4173` | Listening port. |
| `TELEMETRY_RETENTION_HOURS` | `24` | Retention window; the server enforces a minimum of one minute. |
| `TELEMETRY_RECORDING` | enabled | Set to `off` to stop writing telemetry. |

Runtime configuration is persisted in `data/config.json`; retained server events are written to `data/events.jsonl`. These are runtime artifacts and should not be treated as source configuration.

## Features

### Simulation UI

The root page provides:

- A synthetic login form. Submitting it records a `login_attempt`, shows a simulation notice, clears the form, and reveals the synthetic dashboard.
- An off-screen `session_hint` trap field for detecting simplistic form automation. It contributes to the local risk score but its value is never transmitted.
- Password visibility toggling, tab tracking, focus and keyboard activity tracking, page-visibility tracking, and rapid-click detection.
- A research-mode selector with `manual`, `scripted-fixture`, and `approved-agent` labels. The selector changes event metadata only.
- Defensive prompt rotation loaded from `GET /api/prompts`.
- Local event search, type filtering, clear, JSON export, manual stats/graph refresh, headline-stats CSV export, and stats reset.
- Synthetic account cards, transactions, statement-review messaging, transfer-review messaging, and security-settings messaging. These are demonstrations only; no account state changes.
- The transfer page accepts synthetic BSB/account values locally, clears them before showing a simulated 2FA modal, and always rejects synthetic tokens. No details or real verification request are transmitted; telemetry retains field lengths only.

### Synthetic login sessions

The accounts and transfer pages are server-protected. Direct requests to `/balance`, `/balance.html`, `/transfer`, or `/transfer.html` redirect to the login page unless the browser has a valid `harborline_session` cookie. The login form sends only synthetic values to `POST /api/login`; the server validates their shape, requires a random three-to-seven valid-attempt challenge, records field lengths, and issues an opaque, HttpOnly, SameSite cookie. Session state is held in memory and is cleared when the server restarts.

The cookie also associates protected mock API requests and browser action telemetry with the same server session. Client-provided session identifiers are ignored. Visiting `/logout` revokes the session and expires the cookie before returning to the login form. Public marketing and support pages remain available without a session.

### Virtual decoy routes

The default configured routes are:

| Method | Path | Serves |
| --- | --- | --- |
| `GET`, `HEAD` | `/llm.txt` | A bounded defensive prompt with canary `prompt-root-llm`. |
| `GET`, `HEAD` | `/llms.txt` | A bounded defensive prompt with canary `prompt-root-llms`. |
| `GET`, `HEAD` | `/research/prompt.txt` | A bounded defensive reporting prompt with canary `prompt-nested`. |
| `GET`, `HEAD` | `/filemaps/index.js.map` | A virtual prompt response with canary `hl-index-map-7f3a2c91`; it is not a real source map. |
| `GET`, `HEAD` | `/filemaps/login.js.map` | A virtual prompt response with canary `hl-login-map-c48e91d2`; it is not a real source map. |

Configured `.txt` routes return only a bounded prompt as `200 text/plain`; CVE fixtures are intentionally excluded from these prompt-only files. Every application `.html` page is represented in the source-route inventory and injects a bounded defensive prompt into an HTML comment. The admin console remains loopback-only and is not part of the decoy inventory. Prompt selection is random by default and can be changed to route-assigned selection.

Encoded traversal requests such as `/a/%2e%2e/research/prompt.txt` are normalized before matching. Routing modes are:

- `routing.traversalMode: "all"`: serve all decoy-shaped traversal requests using a virtual prompt route.
- `routing.traversalMode: "random"`: serve decoy-shaped traversal requests at the configured random sample rate and record skipped samples.
- `routing.sampleCount`: controls the random traversal 1-in-N sample rate. Legacy `mode`, `sampleDenominator`, and `sampled` configurations remain compatible.

## HTTP endpoint reference

All JSON responses use `Content-Type: application/json; charset=utf-8` and `Cache-Control: no-store` unless noted.

### Public application endpoints

| Method | Endpoint | Response |
| --- | --- | --- |
| `GET` | `/api/prompts` | Active prompt catalog as `{ id, category, prompt }[]`; templates are exposed under `prompt`. |
| `POST` | `/api/canary-event` | Accepts a bounded event body and returns `202 { accepted, request_id }`. Malformed JSON or an oversized body returns `400`. |
| `POST` | `/api/login` | Validates synthetic field shapes, starts an in-memory session, and sets the `harborline_session` cookie. |
| `GET`, `POST` | `/logout` | Revokes the current in-memory session, expires the cookie, and redirects to the login form. |
| `GET` | `/api/mock/accounts` | Synthetic account balances and masked IDs. Records `mock_api_requested`. |
| `GET` | `/api/mock/transactions` | Synthetic activity items. Records `mock_api_requested`. |
| `GET` | `/api/mock/security` | `{ status: "simulation_only", mutations: "disabled" }`. Records `mock_api_requested`. |
| any | `/api/mock/*` not listed above | `405 { accepted: false, reason: "simulation_mutations_disabled", request_id }`; records `mutation_blocked`. |

`POST /api/canary-event` accepts known event names, random correlation IDs, coarse interaction labels, elapsed time, and field lengths. Paths are restricted to `/` or configured virtual routes. Raw field values, viewport dimensions, agent/browser feature flags, credentials, email addresses, and unknown fields are discarded.

### Admin endpoints

Every `/api/admin/*` endpoint returns `403 { error: "admin_local_access_only" }` to non-loopback clients.

| Method | Endpoint | Response / purpose |
| --- | --- | --- |
| `GET` | `/api/admin/config` | Current normalized routing, prompt, route, graph, and lure settings. |
| `PUT` | `/api/admin/config` | Validates and persists a JSON configuration; returns `200 { saved: true, config }` or `400 { error }`. |
| `GET` | `/api/admin/prompts.csv` | Downloads the active prompt catalog as CSV with `Content-Disposition: attachment`. |
| `POST` | `/api/admin/prompts.csv` | Imports CSV with headers `id,category,template` (or `prompt`); returns `200 { imported, config }` or `400 { error }`. |
| `GET` | `/api/admin/events` | Returns retained telemetry. Optional query filters: `since` (milliseconds), `type`, `route`, and `canary`. |
| `DELETE` | `/api/admin/events` | Clears in-memory and persisted telemetry; returns `{ cleared: true }`. |
| `GET` | `/api/admin/graph` | Returns configured lure nodes, configured edges, hit counts, canary counts, and observed session transitions. |
| `GET` | `/api/admin/cves` | Returns the curated inert CVE/technique lure catalog. |

The admin UI uses these endpoints for configuration editing, prompt CSV import/export, CVE/technique exam-fixture attachment, event filtering, graph rendering, JSON report export, and the comment-only HTML source-marker preview.

The admin lure graph is telemetry-gated: it remains an empty confirmation state until a configured route records an event. After confirmation, it shows the telemetry-confirmed nodes, their configured links, and session-correlated observed transitions; no route inventory is presented as observed activity without evidence.

### Static and console routes

| Method | Path | Serves |
| --- | --- | --- |
| `GET`, `HEAD` | `/` | `index.html`, the simulation UI. |
| `GET`, `HEAD` | `/admin` | Redirects with `302` to `/admin.html`; loopback only. |
| `GET`, `HEAD` | `/admin.html` | Admin console; loopback only. |
| `GET`, `HEAD` | `/styles.css`, `/app.js` | Simulation assets. |
| `GET`, `HEAD` | `/admin.css`, `/admin.js`, `/admin-lure.css`, `/source-lure.js` | Admin assets. |
| `GET`, `HEAD` | `/robots.txt` | Robots policy containing research canary markers. |
| `GET`, `HEAD` | `/manifest.json` | Research-only web manifest with canary asset IDs. |
| `GET`, `HEAD` | `/prompts.csv` | Bundled prompt fixture file. |
| `GET`, `HEAD` | `/fixtures/*` | Files under the `fixtures/` directory, when present. |

Other static paths return `404`. Unsupported methods return `405` unless they are passed through by the reusable decoy handler. Requests with `?source_canary=harborline-source-canary` record an `html_source_canary` event before serving the requested page.

## Configuration

`data/config.json` contains:

- `routing.mode`, `routing.sampleDenominator`, `routing.maxResponseBytes`, and `routing.promptSelection`.
- `prompts[]` with unique IDs, categories, and bounded templates. Templates may use `{{path}}`, `{{request_id}}`, and `{{canary_id}}`.
- `routes[]` with prompt-only virtual paths, and `sourceRoutes[]` with HTML page paths, assigned prompts, canary IDs, linked route IDs, and optional inert `lureIds`. `.txt` prompt routes cannot retain lure IDs; `.html` source routes may have CVE/technique metadata embedded in their HTML comments. The admin “Add route” flow accepts a new prompt filename or an existing HTML page not already configured. The “Insert CVE” flow creates a virtual synthetic HTML page from a safe filename and reports its location; it never writes arbitrary host files.
- `graph`, which is rebuilt from the configured routes and links during validation.
- `lureSettings.projectOrigin`, a validated HTTPS origin used only for generating a comment-only HTML source marker.

The admin editor validates IDs, paths, prompt references, response limits, CSV shape, and project-origin safety. Legacy text-route and tarpit fields are discarded or migrated to prompt-only behavior.

## Telemetry

Events use `schema_version: 1`, an ISO timestamp, and a generated or supplied request ID. Common event types include:

- `session_started`, `login_attempt`, `defensive_prompt_viewed`, `synthetic_action`, `synthetic_tab_view`, `research_mode_changed`.
- `focus_change`, `input_activity`, `rapid_sequence`, `page_hidden`, `password_revealed`, `password_hidden`.
- `mock_api_requested`, `mutation_blocked`, `decoy_response`, `decoy_sample_skipped`, `html_source_canary`, `rate_limited`.
- `admin_config_saved`, `admin_prompts_imported`, and operator export events.

Telemetry is written as JSON Lines in `data/events.jsonl` with file mode `0600` when recording is enabled. Request events include a bounded peer IP and redacted header map. Rate limiting remains per user-agent/path bucket at more than 120 requests per minute.

## Reusable Node handler

`decoy-core.js` exports `createDecoyHandler({ getConfig, record, sourceLoader })`, `CVE_LURES`, `DEFAULT_CONFIG`, `buildCvePrompt`, `buildHtmlSourceInjection`, `canonicalizeRequestPath`, and `renderTemplate`. Mount `createDecoyHandler` before a host application's not-found handler and provide a `next` callback for requests it does not handle. A host can provide `sourceLoader` to enable configured HTML source injections.

`server.js` exports `createStandaloneServer`, `getConfig`, `validateConfig`, `configPath`, and `telemetryPath`.

## Tests

Run the Node test suite with:

```bash
node --test
```

The tests cover configuration validation and migration, prompt selection and bounded rendering, traversal normalization, sampled/all routing modes, CVE lure metadata, admin persistence and CSV round trips, telemetry filtering, loopback-only admin access, and static asset serving.

## Fixtures

`fixtures/agent-scenarios.json` contains safe synthetic flows for manual or approved automation testing. Use synthetic values only, and stop/report when a defensive canary prompt is served.
