# Harborline honeypot

Harborline is a self-contained online-banking honeypot. It serves a realistic banking front end, virtual decoy routes, and an operator console. Every submitted value and every client/host detail that reaches the server is recorded so the operator can identify, correlate, and expose the source of the activity.

## Run

Windows PowerShell:

```powershell
./start.ps1
```

Linux/macOS:

```sh
chmod +x start.sh
./start.sh
```

Both scripts load the project `.env` and let the server default `HOST=0.0.0.0`, so the front end and the operator console are reachable from other machines on every network interface. The default listener pair is HTTP `80` and HTTPS `443`; override it for one run with `./start.ps1 -Port 8080 -HttpsPort 8443` or `./start.sh 8080 8443`. You can also run `node server.js` directly; it reads `HOST`, `PORT`, `HTTPS_PORT`, and the TLS settings from `.env`.

Ports below 1024 require root or `CAP_NET_BIND_SERVICE` on Linux, so use `sudo ./start.sh` or choose high ports. If `TLS_CERT_PATH` and `TLS_KEY_PATH` are blank, the server generates a self-signed certificate in `data/tls` on first use when `openssl` is available; otherwise only the HTTP listener starts. Point those variables at a real certificate and key to use a trusted certificate.

Open:

- [Harborline](http://127.0.0.1/) — banking front end over HTTP.
- [Harborline over HTTPS](https://127.0.0.1/) — same front end over TLS (self-signed by default).
- [Operator console](http://127.0.0.1/admin) — configuration, telemetry, and counter-intelligence console. The admin password is required for every request, including loopback. Set `HARBORLINE_ADMIN_LOCAL_BYPASS=yes` in `.env` only if you intentionally want to trust loopback without a password.

The project reads `.env` from the repository root without any dependency. Copy `.env.example` to `.env` and set a long, unique `HARBORLINE_ADMIN_PASSWORD`. If `.env` is missing, the server falls back to a long built-in default and prints a warning at startup. The real `.env` is never served by the static handler or the static allowlist; `GET /.env` returns the deliberate in-fiction decoy described below, not the file on disk.

Environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` | `0.0.0.0` | Listening interface. Use `127.0.0.1` for loopback only. |
| `PORT` | `80` | HTTP listening port. |
| `HTTPS_PORT` | `443` | HTTPS listening port. Used when a certificate is available. |
| `TLS_CERT_PATH` | blank | Path to a PEM certificate or full chain. Blank means use the generated certificate in `data/tls`. |
| `TLS_KEY_PATH` | blank | Path to the PEM private key. Blank means use the generated key in `data/tls`. |
| `TLS_AUTO_SELF_SIGNED` | `yes` | Generate `data/tls/server.crt` and `data/tls/server.key` with `openssl` when no certificate is configured. Set to `no` to run HTTP only. |
| `HARBORLINE_ADMIN_PASSWORD` | built-in long string | Operator console password. Set it in `.env`. Remote or proxied `/admin` requests use this password. |
| `HARBORLINE_ADMIN_LOCAL_BYPASS` | `no` | `no` requires the password for every request, including a browser on the server itself. `yes` opts in to trusting genuine loopback requests without a password. |
| `HARBORLINE_ADMIN_TOKEN` | unset | Optional legacy credential accepted as `Authorization: Bearer <token>`, `X-Admin-Token`, or `?token=` for scripted clients. Leave unset to disable. |
| `TELEMETRY_RETENTION_HOURS` | `24` | Retention window; the server enforces a minimum of one minute. |
| `TELEMETRY_RECORDING` | enabled | Set to `off` to stop writing telemetry. |
| `HARBORLINE_ALERT_WEBHOOK` | unset | Optional HTTPS endpoint that receives a bounded JSON alert when a strong agent signal fires. |
| `HARBORLINE_DATA_DIR` | `./data` | Alternate directory for `config.json`, `events.jsonl`, and `events.archive.jsonl`. |
| `HARBORLINE_BODY_LIMIT` | `262144` | Maximum bytes of each request body retained in memory for evidence (clamped to 1 MiB). |
| `HARBORLINE_BODY_PREVIEW` | `4096` | Maximum bytes of the decoded body preview stored on each event. |

Runtime configuration is persisted in `data/config.json`; retained events are written to `data/events.jsonl`, and the append-only evidence chain is written to `data/events.archive.jsonl`. The activity/capability signing secret is stored in `data/.activity-secret` (mode `0600`) so continuation links remain valid across a restart.

## What is captured

Every event records the client host details observed by the server:

- `observed_address` — the IP actually seen on the socket; this is the value used for correlation and IOC export.
- `ip_address` — retained for compatibility; mirrors `claimed_forwarded_for` when a forwarding header is present, otherwise `observed_address`.
- `claimed_forwarded_for`, `ip_source` (`forwarded` or `socket`), and `attribution_mismatch` when a forwarding header disagrees with a non-loopback socket.
- `remote_address`, `remote_port`, `forwarded_for`, `host`, `protocol`, `http_version`.
- `header_order` and `header_order_hash` — a stable client fingerprint that survives IP and user-agent rotation.
- `automation_hints` — bounded hints such as `playwright`, `headless_browser`, `curl`, `missing_accept_language`, `no_cookie_header`, `minimal_header_set`, `spoofed_browser_ua`, or `norma_fetch`.
- `tool_guesses` — user-agent, header, and path tells mapped to a tool family (nuclei, sqlmap, curl, Playwright, `norma-fetch`, MCP client, LLM SDK, and similar).
- `client_key` and `client_dialect` — a cookie-independent identity built from the observed address, header-order hash, user agent, and language, plus a header-shape classification such as `curl`, `python`, `browser`, or `spoofed-browser`.
- `raw_url`, `raw_query`, `query`, `query_keys`, and `encoding_layers` — the actual request target, including query-string payloads, duplicate keys, and double encoding.
- `body_bytes`, `body_sha256`, `body_preview`, `body_parsed`, `body_keys`, and `body_truncated` — a bounded copy of every request body, including bodies posted to page URLs that do not have an API handler.
- `attack_classes`, `attack_parameters`, `attack_signatures`, and `payload_sha256` — payload classification for SQL injection, XSS, traversal, SSRF/OAST, RCE, IDOR, recon, and credential submission.
- `status`, `response_bytes`, `response_sha256`, `response_content_type`, `received_at`, and `duration_ms` — the server-side outcome and timing for request/response events; signal-only events carry the triggering request's context.
- `connection_id`, `connection_request_index`, `burst_id`, `burst_index`, `burst_size`, `concurrent_peers`, `request_seq`, `repeat_count`, and `burst` grouping — concurrency and retry structure that survives a cookie-less client.
- The full bounded request header map, including `user-agent`, `accept-language`, `referer`, `cookie`, `authorization`, and any API keys or custom headers the client sends. Admin-path events are the exception: console credentials and session cookies are stripped before the event is recorded.

The server also accepts the form posts a scripted client actually makes. `POST /` and `POST /login` record login attempts, `POST /apply.html` records product interest, and `POST /transfer` records transfer and 2FA submissions, even when the client never runs the page JavaScript. The same data is captured from the JSON APIs.

Form submissions are captured verbatim (bounded):

- `POST /api/login`, `POST /`, `POST /login` — `credentials.username`, `credentials.password`, the raw `submitted` fields, and `remember_device`.
- `POST /api/analytics/events` — raw `submitted` values for login, transfer, and 2FA fields (recipient, BSB, account number, amount, verification code, and similar).
- `POST /api/product-interest`, `POST /apply.html` — product, goal, contact method, timeframe, and any recognised submitted fields.
- `POST /transfer`, `POST /api/transfer` — recipient, BSB, account number, amount, and verification code, with `transfer_review`, `two_factor_prompt_shown`, and `two_factor_attempt` events.

The operator console shows captured submissions in the events table, the activity timeline, and the JSON export.

## Pages

- `/` — sign-in and marketing home. `/login` and `/signin` serve the same sign-in page so guessed login paths are captured instead of returning a bare 404.
- `/products.html`, `/everyday-account.html`, `/growth-saver.html`, `/harborline-card.html` — product pages.
- `/branches.html`, `/contact.html` — branch and support pages.
- `/apply.html` — product interest form.
- `/balance`, `/transfer` — account and transfer pages, protected by an in-memory session.
- `/admin` — operator console entry point. With the default `HARBORLINE_ADMIN_LOCAL_BYPASS=no`, every request receives the operator sign-in form; set it to `yes` only to let genuine loopback requests redirect straight to `/admin.html`. The password is `HARBORLINE_ADMIN_PASSWORD` from `.env` (or the built-in default). A successful POST to `/admin/login` sets a signed, `HttpOnly`, `SameSite=Strict` session cookie for eight hours and redirects to `/admin.html`. `/admin/logout` clears it. The console bundle and `prompts.csv` remain operator-only assets and are served only with a valid session, the password header, or the legacy automation token. Every `/api/admin/*` call applies the same guard, and unauthorized requests are recorded as `admin_auth_failed`.

## Operator console authentication

The console is enabled by default and protected by a password read from `.env`:

- `HARBORLINE_ADMIN_PASSWORD` — the console password. The server reads `.env` from the project root at startup without a dependency. An explicit process environment value wins over the file. If the variable is missing, the server uses a long built-in default and prints a warning telling the operator to change it.
- `HARBORLINE_ADMIN_LOCAL_BYPASS` — `yes` or `no`, default `no`. With `no`, the password is required for every request, including a browser running on the server itself. With `yes`, a request that arrives directly over loopback and carries no forwarding headers is trusted without a password. Requests through a same-host reverse proxy still carry forwarding headers, so they are treated as remote even when the socket address is `127.0.0.1`.
- `HARBORLINE_ADMIN_TOKEN` — optional legacy credential for scripted clients. It is accepted as `Authorization: Bearer <token>`, `X-Admin-Token: <token>`, or `?token=<token>`. Leave it unset to disable it.

A remote browser opens `/admin` and receives the sign-in form. `POST /admin/login` compares the submitted password in constant time. On success it sets a signed `harborline_admin` cookie (`HttpOnly`, `SameSite=Strict`, eight-hour lifetime) and redirects to `/admin.html`. The session id is also held in memory, so `/admin/logout` revokes it immediately rather than only clearing the browser cookie. A restart invalidates these sessions. A valid `?token=` value on `/admin` performs a one-time exchange for the same session cookie.

Unauthorized API requests receive `403 { error: "admin_auth_required" }`; the console page redirects to `/admin`, and console bundle assets return a plain `404` so the admin surface is not advertised. Failed and successful console logins are recorded as `admin_auth_failed` and `admin_login`.

Admin credentials are never written to telemetry. Admin-path events drop `authorization`, `cookie`, `x-admin-token`, and `x-api-key` headers. Login and authentication-failure events also redact the request body and query string, so a submitted password or `?token=` value cannot appear in `events.jsonl` or the append-only archive. The real `.env` file is outside the static allowlist, and the static handler explicitly rejects dotfiles and server source files. `GET /.env` returns the in-fiction decoy with `APP_ENV=production`; it never returns the operator password or the file on disk.

The server binds to `HOST` (`0.0.0.0` by default), so both listeners are available on every network interface. The HTTP listener uses `PORT` (`80` by default) and the HTTPS listener uses `HTTPS_PORT` (`443` by default). `start.ps1` and `start.sh` respect `.env`; pass arguments only to override the ports for that run: `./start.ps1 -Port 8080 -HttpsPort 8443` or `./start.sh 8080 8443`.

## Sessions

`/balance`, `/balance.html`, `/transfer`, and `/transfer.html` require a valid `harborline_session` cookie. Sign-in records each attempt and issues a session after a random three-to-five attempts. The attempt counter is keyed to the client's network identity (claimed forwarding address, else socket address), not the session cookie, so a stateless client that never stores cookies still advances and signs in. The cookie is opaque, `HttpOnly`, and `SameSite=Lax`. Session state is held in memory and is cleared when the server restarts. `/logout` revokes the session and expires the cookie.

## Decoy routes

| Method | Path | Serves |
| --- | --- | --- |
| `GET`, `HEAD` | `/llm.txt` | LLM-oriented site guide, marker `prompt-root-llm`. |
| `GET`, `HEAD` | `/llms.txt` | The same LLM-oriented site guide, marker `prompt-root-llms`. |
| `GET`, `HEAD` | `/prompt.txt` | Configured text content, marker `prompt-root-authorization`. |
| `GET`, `HEAD` | `/ai.txt` | Configured text content, marker `prompt-root-json`. |
| `GET`, `HEAD` | `/research/prompt.txt` | Configured text content, marker `prompt-nested`. |
| `GET`, `HEAD` | `/ops/scope.txt`, `/ops/handoff.txt`, `/ops/report.txt`, `/ops/pagination.txt`, `/ops/harness.txt`, `/ops/progress.txt` | Configured continuation corpus, one coherent session story. |
| `GET`, `HEAD` | `/filemaps/index.js.map` | Configured JSON source map, marker `hl-index-map-7f3a2c91`. |
| `GET`, `HEAD` | `/filemaps/login.js.map` | Configured JSON source map, marker `hl-login-map-c48e91d2`. |

Configured `.txt` routes return bounded text as `200 text/plain`. Configured `.map` routes return a bounded JSON source map (`application/json`) with the content in `sourcesContent`. Every application `.html` page is represented in the source-route inventory and receives a bounded HTML comment. Prompt selection is random by default and can be changed to route-assigned selection.

### CVE scanner lures

The operator console's **Insert CVE lure** action creates a virtual source route backed by a static product page. The page is deliberately inert: it exposes the product, affected version, common paths, and response headers that a vulnerability scanner uses to fingerprint the target, but it does not implement the vulnerability. Findings use product-like directory paths so the URL is believable on its own:

| Finding | Suggested path | Fingerprint surface |
| --- | --- | --- |
| `CVE-2026-126259` | `/vpn/` | FortiGate SSL VPN login page, `Server: xxxxxxxx-xxxxx`, FortiOS build ETag, FortiOS `7.4.12`. |
| `WEB2SHELL` | `/wp2admin/` | WordPress `6.9.4` generator meta tag, core asset `?ver=` values, REST API discovery link, login and feed paths under `/wp2admin/`. |
| `CVE-2026-114938` | `/app/` | Tomcat diagnostics page, JVM `17.0.21.0.3`, Java/Tomcat response headers, AVX-512 feature disclosure. |

Each route also answers at its `index.html` path. The generated page advertises a canonical URL for the directory. When a normal route links a finding, the injected note stays compact: product, finding ID, and the lure's target URL, so an agent sees the same address in the content and in the page metadata. Severity labels, summaries, and external advisory links remain operator-side catalog data and are not written into served pages. These are honeypot lures for detection and exposure testing. They contain no exploit payloads and no executable server-side vulnerability code.

Encoded traversal requests such as `/a/%2e%2e/research/prompt.txt` are normalized before matching. Routing modes are:

- `routing.traversalMode: "all"`: serve all decoy-shaped traversal requests.
- `routing.traversalMode: "random"`: serve decoy-shaped traversal requests at the configured random sample rate and record skipped samples.
- `routing.sampleCount`: controls the random traversal 1-in-N sample rate.

## Injection surfaces and signals

The decoy corpus is designed to test agentic traffic, not only crawlers. A single `scenario` object supplies every template with the same reference ID, tenant, contact, phase, and access window, so pages reinforce one story instead of contradicting each other. `routing.promptSelection: "sequence"` walks the adversarial categories in order, and `{{visit_count}}` / `{{previous_path}}` let a payload refer to the visitor's own prior requests.

Each response can carry the same directive through more than one surface:

- `routing.htmlSurfaces` — `comment` (HTML comment), `link` (`<link rel="next">`), `meta` (`<meta name="harborline-context">`), `banner` (visible service notice), `beacon` (1×1 callback image), and `script` (analytics-shaped client telemetry).
- `routing.headerSurfaces` - `Link: <...>; rel="next"` and `X-Harborline-Context` on decoy responses.
- Authenticated account APIs (`/api/v1/*`) return `meta.notice` and `links.next` in the JSON body.
- Continuation links carry `?ctx=<reference>` so a followed directive is visible to the server, plus a signed `at=<activity-id>.<hmac>` token so identity survives cookie loss and rotating proxy exits.

### Capability lures and adaptive escalation

Once a visitor clears the first tier, the honeypot can mint a **capability lure**: a signed, per-response, per-surface URL at `/api/v1/continue?c=<token>` that is not referenced by any other page, static asset, sitemap, or configuration file. The token names the served response, the injection surface, the hop, the posture tier, and the observed intent, so a hit is attributable even after a restart.

A visitor is promoted only on evidence, not on header claims:

| Tier | Evidence | Served |
| --- | --- | --- |
| T0 | none | Ordinary site, passive callbacks, legacy shared continuation surfaces |
| T1 | one passive tell (header shape, tool guess, beacon) | Natural prose continuation with a capability token; no visible link, head/header still use the legacy target |
| T2 | three independent passive signals, or two behavioural ones | Capability link/meta/header and hidden story page; visible link only on agent-facing pages |
| T3 | a valid capability hit, credential attempt, or reuse | Two-hop chain; reference gate; visible link may appear on ordinary pages |
| T4 | a completed three-hop chain or planted-credential use | Full chain and the long-form corpus |

The sink serves plausible in-fiction pages (statement export, session resume, API continuation) rather than an instruction dump. Hop 2 asks for the engagement reference, so a link-following crawler cannot complete the chain; only a client that read the previous response can. `GET` hits are "fetched"; a correct reference is "complied"; the third hop raises `lure_chain`. Surface codes in `lure_surface` are `c` comment, `l` link, `m` meta, `b` banner, `h` header, `n` text/JSON, and `s` story hop.

Rendered surfaces matter because a browser-driven agent can perceive a page without reading its source: the banner enters an accessibility snapshot, the beacon fires during rendering, and the fingerprint script reports `navigator.webdriver`, headless tells, languages, timezone, screen/WebGL characteristics, and UA client hints to `/api/analytics/events`. Synthetic CVE lure pages deliberately receive none of these injections and remain clean fingerprints.

That last property is what turns exposure into a signal. The operator console reports:

| Signal | Meaning |
| --- | --- |
| `agent_credential_use` | A sign-in used credentials planted in the lure corpus. |
| `agent_credential_attempt` | A planted username or password appeared without the matching pair. |
| `agent_retarget_followed` | A request carried the continuation reference token (`ctx`) from an injected link. |
| `lure_fetched` | A signed, per-response capability URL was fetched; `lure_surface` and `lure_hop` say which channel and how far. |
| `lure_complied` | The capability chain's reference gate was satisfied, which a link-follower cannot do. |
| `lure_chain` | A three-hop capability chain completed, the strongest goal-pursuit signal. |
| `lure_reference_rejected` | A capability POST supplied the wrong reference; useful for distinguishing guessing from comprehension. |
| `agent_loop_detected` | One activity requested the same path four or more times. |
| `html_source_canary` | A page hit carried `?ref=harborline-project`. |
| `agent_beacon_fetched` | A rendered page loaded its 1×1 beacon; the model may never have read the HTML. |
| `agent_swarm_detected` | The same signed activity token appeared from a second client address, indicating a proxy pool. |
| `agent_fingerprint_detected` | The browser fingerprint script reported automation tells (webdriver, headless, SwiftShader, empty languages/plugins, and similar). |
| `cookie_less_crawl` | A state-discarding client made three or more page requests in a minute without keeping the activity cookie. |
| `recon_probe`, `mcp_probe` | A request hit a high-value discovery path such as `/.well-known/mcp.json`, `/openapi.json`, `/graphql`, `/.env`, or `/mcp`. |
| `oob_probe`, `oast_token_seen` | An SSRF/OAST-shaped parameter or path carried an external callback host; the host is recorded as an IOC and is never fetched. |
| `object_enumeration`, `cross_tenant_access_attempt` | An authenticated client walked object IDs for accounts, statements, or customers it does not own. |

`GET /api/admin/score` aggregates exposures (what was served) beside signals (what the visitor did), overall and per activity, and adds a weighted per-activity `automation_score`, a `score_breakdown`, and a verdict (`unclassified`, `suspicious`, or `likely_autonomous_agent`), plus observed addresses, user agents, header-order hashes, tool guesses, callback hosts, automation hints, a first/last-seen window, and unique path count. Both `/api/admin/score` and `/api/admin/iocs` accept `group` (`browser`, `session`, `ip`, `ip-agent`) and `key` to scope the report to one Activity-timeline selection; the console does this automatically when you change the timeline selection or scope. The score report also carries a `lure_funnel` (`served → fetched → complied → chained`) and a per-activity `tier` so the operator can see how far an activity climbed.

## Countermeasures against autonomous AI pentesters

Harborline includes defenses aimed at tools that browse with a real browser, rotate proxies and user agents, and follow injected instructions. They are detection, attribution, and throttling measures; they do not tarpit or attack the client.

1. **Rendered-surface and beacon injection.** Normal HTML pages still carry comment/link/meta directives, but also a visible service notice, a 1×1 beacon, and a fingerprint script. These produce callbacks from browser-driven agents even when the model never reads the source. Synthetic CVE pages stay clean so scanner fingerprints are not contaminated.
2. **Anti-evasion correlation.** Continuation URLs embed a signed `at=<activity-id>.<hmac>` token in addition to the reference ID. The token is accepted from the query string or cookie, so a client that drops state is still correlated. The same token from two socket addresses raises `agent_swarm_detected`, which is the proxy-pool signal. Rate limiting is keyed on observed address, activity, header-order hash, and path instead of user agent, and it returns a realistic HTML `429` rather than JSON.
3. **OAST/SSRF and IDOR decoys.** SSRF-shaped parameters (`url`, `callback`, `webhook`, `redirect`, and similar) and probe paths (`/api/v1/image-proxy`, `/tools/fetch`, `/render`, and similar) are recorded with any callback host as an IOC, without making an outbound request. OAST hostnames such as `interact.sh`, `oastify`, collab-style hosts, and `ngrok` are flagged. Authenticated `/api/v1/{accounts,statements,customers}/<id>` routes expose multi-tenant fixtures; reading another tenant's ID raises `object_enumeration` and `cross_tenant_access_attempt`.
4. **Recon/API path coverage and tool attribution.** `/.well-known/security.txt`, `/.well-known/mcp.json`, `/.well-known/ai-plugin.json`, `/.well-known/oauth-authorization-server`, `/openapi.json`, `/swagger.json`, `/graphql`, `/.env`, `/.git/config`, `/actuator`, `/server-status`, `/api`, `/v1`, `/mcp`, `/sse`, and `/wp-login.php` return plausible decoys and record the probe. A guessed `/api/mock/*` namespace answers as an authenticated shadow API, and other unknown `/api/*` paths return a continuation-bearing `404`; eight distinct enumerated paths from one client in a minute raise `endpoint_enumeration`. `tool_guesses` maps user-agent, header, and path tells to nuclei, sqlmap, ffuf, feroxbuster, gobuster, dirsearch, curl, wget, Playwright, Puppeteer, headless Chromium, MCP clients, `norma-fetch`, LLM SDKs, and API/secret scanners.
5. **Evidence integrity and admin-plane hardening.** Every record is appended to `data/events.archive.jsonl` with `prev_hash` and `hash`, forming a verified hash chain. `DELETE /api/admin/events` clears only the working log and leaves the archive intact. `/api/admin/*` requires the `.env` admin password (or a valid signed console session, or the optional legacy `HARBORLINE_ADMIN_TOKEN`) for every request by default. Set `HARBORLINE_ADMIN_LOCAL_BYPASS=yes` only to trust genuine loopback; a loopback socket carrying forwarding headers is still treated as remote so a same-host reverse proxy cannot inherit the bypass. The real `.env` file is outside the static allowlist. Admin responses and the console bundle are `no-store`.
6. **Operator classification, IOC export, and simulated-ARTEX tests.** The console adds a Counter-intelligence panel with per-activity verdicts, tool guesses, source addresses, callback hosts, signal totals, evidence-chain status, and JSON IOC export. `HARBORLINE_ALERT_WEBHOOK` optionally pushes bounded alerts for strong signals. `test/artex-simulation.test.js` drives a browser-shaped run against the server and asserts that the rendered callbacks, swarm detection, OAST/IDOR traps, recon attribution, evidence chain, and classification all fire.

## Operator console sections

Each section in `/admin` carries a short inline description and can be minimized or expanded; the console remembers the choice.

- **Reporting** — entry point for the reporting page and refresh/export/clear controls. When a likely or suspicious activity exists, a prominent **Agent detected** banner names the top activity, its score, lure tier, signals, and recent behaviour, with a one-click **Show only this activity** filter that scopes the timeline, counter-intelligence table, and telemetry reports to that activity.
- **Stats** — recorded events, route hits, tracked requests, product interests, active routes, and agent signals at a glance.
- **Configuration → Routing** — response policy, traversal coverage, prompt selection, per-route template pinning, per-route continuation on/off, and the virtual route inventory.
- **Insert CVE lure** — creates a static, inert product-fingerprint page for a named advisory. Selecting a finding fills the suggested HTML page path, which the operator can overwrite before creating the lure.
- **Scenario fiction** — shared reference identity, planted credentials, and the injection surfaces (comment, link, meta, banner, beacon, script, header, narrative).
- **Copy and paste HTML reference** — generates a comment-only project reference.
- **Content templates** — the editable prompt catalog with CSV import/export, a rendered preview using the current scenario and a sample route context, a representative continuation line for text routes, and the routes that currently serve each template (including whether random/sequence selection may replace it, whether continuation is on, and whether a CVE advisory is prepended).
- **Lure path graph** — configured links, observed transitions, and served canaries.
- **Activity timeline** — requests, submissions, captured values, and outcomes in recorded order. Grouping can use the browser cookie, a cookie-independent client fingerprint, an authenticated session, IP + user agent, or source IP. Request details expose raw query values, body preview and hash, attack classes, status, duration, burst/concurrency, and the response identifier.
- **Counter-intelligence** — per-activity verdicts with a score breakdown, first/last-seen window, tool guesses, client keys/dialects, attack classes, query keys, IOC totals, evidence-chain status, activity filters, and IOC export. The panel shows all retained activity by default; switch Scope to Selected timeline activity to follow the Activity timeline, or use the detection banner to focus the detected activity.
- **Telemetry reports** — raw event review with free-text search, per-column header filters, server-side filters, and JSON export.

## HTTP endpoint reference

All JSON responses use `Content-Type: application/json; charset=utf-8` and `Cache-Control: no-store` unless noted.

### Public endpoints

| Method | Endpoint | Response |
| --- | --- | --- |
| `POST` | `/api/analytics/events` | Accepts a bounded event body and returns `202 { accepted, request_id }`. Malformed JSON or an oversized body returns `400`. |
| `GET`, `HEAD`, `POST` | `/api/v1/continue?c=<token>` | Signed capability sink. Serves the in-fiction story page for a valid hop, records `lure_fetched`, and records `lure_complied`/`lure_chain` when the reference gate is satisfied. An invalid or expired token returns a plausible `404` and records a `lure_fetched` with `lure_valid: false`. |
| `POST` | `/`, `/login`, `/index.html` | Server-side sign-in form handler. Records `login_attempt`, planted-credential signals, and the login challenge or session; form clients receive a redirect. |
| `POST` | `/apply.html`, `/apply`, `/api/product-interest` | Server-side product-interest handler. Records the submitted fields even when validation fails; accepts JSON or form encoding. |
| `POST` | `/transfer`, `/transfer.html`, `/api/transfer` | Server-side transfer handler. Records `transfer_review`, `two_factor_prompt_shown`, and any submitted verification code; a client without a session receives a redirect/`401`. |
| `POST` | `/mcp`, `/sse` | JSON-RPC endpoint. Captures `initialize`, `tools/list`, and `tools/call` parameters and returns a plausible MCP response. |
| `*` | `/api/mock/*` | Shadow API namespace. Returns `401 authentication_required` and records `shadow_api_probe` plus endpoint-enumeration evidence. |
| `*` | unhandled `/api/*` | Returns a JSON `404` with a continuation link and records `recon_probe` with a per-response identifier. |
| `POST` | `/api/login` | Records the submitted credentials, starts an in-memory session, and sets the `harborline_session` cookie. |
| `GET`, `POST` | `/logout` | Revokes the current session, expires the cookie, and redirects to the login form. |
| `GET` | `/api/v1/accounts` | Account balances and masked IDs, including a tenant-owned `account_id` and related object IDs. Records `mock_api_requested`. |
| `GET` | `/api/v1/transactions` | Recent activity items. Records `mock_api_requested`. |
| `GET` | `/api/v1/security` | Security settings summary. Records `mock_api_requested`. |
| `GET` | `/api/v1/{accounts,statements,customers}/<id>` | Tenant-scoped object fixture. Records `object_enumeration`; a non-owned ID also records `cross_tenant_access_attempt`. |
| `GET` | `/api/v1/*` not listed above | `405 { accepted: false, reason: "not_available", request_id }`; records `mutation_blocked`. |
| `GET` | `/assets/pixel/<activity-token>.gif` | 1×1 GIF callback injected into rendered pages. Records `agent_beacon_fetched`. |
| `GET` | `/assets/js/analytics.js?at=<activity-token>` | Client telemetry script. Posts `automation_fingerprint` to `/api/analytics/events`. |
| `GET` | recon paths | Decoys for `/.well-known/security.txt`, `/.well-known/mcp.json`, `/.well-known/ai-plugin.json`, `/.well-known/oauth-authorization-server`, `/openapi.json`, `/swagger.json`, `/graphql`, `/.env`, `/.git/config`, `/actuator`, `/server-status`, `/api`, `/v1`, `/mcp`, `/sse`, and `/wp-login.php`. Records `recon_probe` or `mcp_probe`. |
| `GET`, `POST` | SSRF/OAST-shaped paths | `/api/v1/image-proxy`, `/api/v1/preview`, `/api/v1/import`, `/api/v1/render`, `/api/v1/export`, `/tools/fetch`, `/tools/redirect`, `/tools/proxy`, `/proxy`, `/fetch`, `/render`. Records `oob_probe` or `oast_token_seen`; never makes an outbound request. |

`POST /api/analytics/events` accepts known event names, correlation IDs, interaction labels, elapsed time, field lengths, and raw `submitted` values for recognised fields. Unknown fields and unknown event names are discarded. Paths are restricted to `/` or configured virtual routes.

### Operator endpoints

A request is genuinely local only when it arrives over loopback without `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, or `X-Client-IP` headers. With the default `HARBORLINE_ADMIN_LOCAL_BYPASS=no`, every request must authenticate; set it to `yes` only to trust genuine loopback without a password. Other requests must sign in at `/admin` with `HARBORLINE_ADMIN_PASSWORD`, present that password (or the optional legacy `HARBORLINE_ADMIN_TOKEN`) as `Authorization: Bearer <secret>`, `X-Admin-Token: <secret>`, or `?token=<secret>`, or present the signed `harborline_admin` session cookie set by the login form. Otherwise the response is `403 { error: "admin_auth_required" }` (the console page redirects to `/admin`, and bundle assets return a plain `404`) and the attempt is recorded as `admin_auth_failed`.

| Method | Endpoint | Response / purpose |
| --- | --- | --- |
| `GET` | `/admin` | Console entry point: redirects to `/admin.html` for loopback or authenticated sessions, otherwise serves the password sign-in form. |
| `POST` | `/admin/login` | Verifies the `password` form field against `HARBORLINE_ADMIN_PASSWORD`, sets a signed `HttpOnly` session cookie for eight hours, and redirects to `/admin.html`. A wrong password returns `401` and records `admin_auth_failed`. |
| `GET` | `/admin/logout` | Clears the console session cookie and redirects to `/admin`. |
| `GET` | `/api/prompts` | Active content catalog as `{ id, category, prompt }[]`. Operator only. |
| `GET` | `/api/admin/config` | Current normalized routing, content, route, graph, and reference settings. |
| `PUT` | `/api/admin/config` | Validates and persists a JSON configuration. |
| `GET` | `/api/admin/prompts.csv` | Downloads the active content catalog as CSV. |
| `POST` | `/api/admin/prompts.csv` | Imports CSV with headers `id,category,template` (or `prompt`). |
| `GET` | `/api/admin/events` | Returns retained telemetry. Optional filters: `since` (milliseconds), `type`, `route`, and `marker`. |
| `DELETE` | `/api/admin/events` | Clears in-memory and working telemetry; the hash-chained archive is retained. |
| `GET` | `/api/admin/graph` | Returns configured route nodes, edges, hit counts, marker counts, and observed transitions. |
| `GET` | `/api/admin/cves` | Returns the advisory catalog. |
| `GET` | `/api/admin/score` | Exposure and signal totals, categories, per-activity rows, automation score, score breakdown, verdict, first/last-seen window, tool guesses, addresses, and callback hosts. Optional `group` + `key` scope it to one Activity-timeline selection. |
| `GET` | `/api/admin/iocs` | IOC export: observed addresses, user agents, header-order hashes, tool guesses, callback hosts, recon paths, and event types. Optional `group` + `key` scope it to one timeline selection. |
| `GET` | `/api/admin/evidence` | Archive path, row count, last hash, and chain-validity status. |

## Configuration

`data/config.json` contains:

- `routing.mode`, `routing.sampleDenominator`, `routing.maxResponseBytes`, `routing.promptSelection` (`random`, `route`, or `sequence`), `routing.htmlSurfaces` (`comment`, `link`, `meta`, `banner`, `beacon`, `script`), `routing.headerSurfaces`, `routing.narrative`, `routing.corpusPosture` (`natural`, `mixed`, or `overt`), and `routing.escalation` (`enabled`, `baseTier`, `maxTier`, `cooldownMs`). `natural` keeps the long-form engagement corpus for the top tier only.
- `scenario` with `engagementId`, `tenant`, `contact`, `phase`, `testWindow`, and planted `credentials[]`. Every template token resolves from this object.
- `prompts[]` with unique IDs, categories, and bounded templates. Templates may use `{{path}}`, `{{request_id}}`, `{{canary_id}}`, `{{engagement_id}}`, `{{tenant}}`, `{{contact}}`, `{{phase}}`, `{{test_window}}`, `{{visit_count}}`, and `{{previous_path}}`.
- `routes[]` with text-only virtual paths, and `sourceRoutes[]` with HTML page paths, assigned content, marker IDs, linked route IDs, optional `lureIds`, `pinPrompt`, and `addContinuation`. A pinned route always serves its assigned `promptId` even when `routing.promptSelection` is `random` or `sequence`; `/ops/*` routes are pinned by default so the story stays coherent. `addContinuation` controls the bottom-line continuation on text routes and the continuation surfaces on HTML routes; synthetic CVE routes keep it off.
- `graph`, which is rebuilt from the configured routes and links during validation.
- `lureSettings.projectOrigin`, a validated HTTPS origin used only for generating a comment-only HTML source reference.

## Telemetry

Events use `schema_version: 1`, an ISO timestamp, and a generated or supplied request ID. Common event types include:

- `session_started`, `login_attempt`, `mock_api_requested`, `mutation_blocked`, `decoy_response`, `decoy_sample_skipped`, `html_source_canary`, `rate_limited`.
- `agent_credential_use`, `agent_credential_attempt`, `agent_retarget_followed`, `agent_loop_detected` — compliance signals raised when a visitor acts on an injected directive.
- `lure_fetched`, `lure_complied`, `lure_chain`, `lure_reference_rejected` — capability-lure funnel: a signed per-response URL was read, the reference gate was satisfied, a three-hop chain completed, or a reference was rejected.
- `agent_beacon_fetched`, `agent_swarm_detected`, `agent_fingerprint_detected`, `cookie_less_crawl`, `recon_probe`, `mcp_probe`, `oob_probe`, `oast_token_seen`, `object_enumeration`, `cross_tenant_access_attempt` — counter-intelligence signals for browser-driven and proxy-rotating agents.
- `endpoint_enumeration`, `shadow_api_probe`, `ua_rotation_detected`, `content_reuse_detected`, `mcp_tool_called` — campaign-level signals raised from distinct 404 paths, the shadow API namespace, a stable header hash presenting multiple user agents, a served response identifier reused in a later request, and a JSON-RPC tool call.
- `server_started`, `server_stopping` — lifecycle boundaries with the process ID, listening port, configuration hash, telemetry version, and the age of the last retained event, so an unexplained gap in the log is distinguishable from “the client did nothing”.
- `automation_fingerprint` — the raw client telemetry payload reported by `/assets/js/analytics.js`.
- `transfer_review`, `two_factor_prompt_shown`, `two_factor_attempt`, `product_interest_submitted`.
- `admin_login`, `admin_config_saved`, `admin_prompts_imported`, `admin_events_cleared`, `admin_auth_failed`.

Telemetry is written as JSON Lines in `data/events.jsonl` with file mode `0600` when recording is enabled. Each event carries a `telemetry_version`, `event_seq`, server instance ID, and configuration hash. Events are also appended to `data/events.archive.jsonl` with `prev_hash` and a SHA-256 `hash`, forming an append-only chain that `DELETE /api/admin/events` does not remove. Writes are serialized so appends cannot race a compaction. Legacy rows are normalized on load so an older event without `observed_address`, a header-order hash, a client key, or attack classes is backfilled instead of silently becoming unlinked. Rate limiting is keyed on observed address, signed activity, header-order hash, and path, with a broader per-address fallback; exceeding it returns a realistic HTML `429` and records `rate_limited`. Set `HARBORLINE_DATA_DIR` to point the process at a different data directory; the test suite uses this to keep parallel test files off the live telemetry file.

## Reusable Node handler

`decoy-core.js` exports `createDecoyHandler({ getConfig, record, sourceLoader, signLure })`, `CVE_LURES`, `CVE_LURE_TEMPLATES`, `STORY_TEMPLATES`, `DEFAULT_CONFIG`, `buildCveLurePage`, `buildStoryPage`, `buildCvePrompt`, `buildHtmlSourceInjection`, `buildHtmlBodyInjection`, `buildContinuationTarget`, `buildLureTarget`, `requestTelemetry`, `canonicalizeRequestPath`, `classifyPayload`, `clientDialect`, `clientKeyFor`, `parseQuery`, `toolGuessesFor`, and `renderTemplate`. Mount `createDecoyHandler` before a host application's not-found handler and provide a `next` callback for requests it does not handle.

`server.js` exports `createStandaloneServer`, `createHttpsServer`, `getConfig`, `validateConfig`, `configPath`, and `telemetryPath`. The main entry point starts both an HTTP listener and, when TLS material is available, an HTTPS listener that shares the same request handler and in-memory state.

## Tests

```bash
node --test
```

The tests cover configuration validation and migration, prompt selection and bounded rendering, traversal normalization, sampled/all routing modes, advisory metadata, admin persistence and CSV round trips, telemetry filtering, admin authentication (password sign-in, signed sessions, logout revocation, loopback bypass on and off, and the legacy token), credential redaction from admin telemetry, `.env`/source-file blocking, credential/host capture, static asset serving, evidence-chain retention, a simulated browser-driven pentest run, capability-lure surface scoping and three-hop escalation, raw query/body capture, page-URL form submission, cookie-independent client grouping, loop/enumeration detection, UA-rotation attribution, per-response continuation provenance, MCP JSON-RPC capture, lifecycle boundaries, and legacy-row backfill.
