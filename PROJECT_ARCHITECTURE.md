# SENTINELAI — Project Architecture

This document explains **how** SENTINELAI — Universal LLM-Assisted Automated Web Application Security Scanner
— is built and **why** the design looks the way it does. It complements `README.md`, which covers installation
and usage.

---

## 1. Design goals

1. **Authorised scope is a hard invariant.** No code path may contact a host outside the selected scope:
   either an entry in the bundled allow-list, or one host/port/path prefix that the operator explicitly
   attested they are authorised to test. This must hold even if the UI is malicious or the API is called
   directly.
2. **Passive by construction.** There is no active-attack mode to enable by accident.
3. **The LLM is never authoritative.** AI output is advisory data stored next to—not over—scanner facts.
4. **Graceful degradation.** Missing ZAP, missing Ollama, a read-only reports volume or an unreachable
   target must each produce a clear, non-destructive outcome.
5. **Explainable triage.** Every automated judgement can be traced to a rule, an HTTP response or a cited
   document. No hidden vector store, no opaque scoring.
6. **Runs on a modest laptop.** 7.7 GB RAM, no GPU, one scan at a time, bounded crawls and capped AI calls.

Non-goals: multi-user tenancy, internet-facing hardening, authenticated scanning, role-based access control,
active exploitation, active ZAP scanning, compliance certification.

---

## 2. Component map

| Component | Responsibility | Key files |
| --- | --- | --- |
| Application factory | Wiring, lifespan, CORS, error handlers | `backend/app/main.py` |
| Settings | Typed config, `.env`, derived paths | `backend/app/config.py` |
| Database | Engine/session factory, schema creation | `backend/app/database.py`, `models/` |
| Scope guard | Target resolution and every URL/address check | `scanner/scope_guard.py` |
| ZAP engine | Spider, passive wait, alert retrieval, filtering | `scanner/zap_engine.py` |
| Python checks | Bounded HTTP GETs and rule evaluation | `scanner/custom_checks.py` |
| Reconnaissance | Bounded same-scope crawl, resource and fingerprint discovery | `scanner/recon.py` |
| Normaliser | ZAP/Python → one `UnifiedFinding`, dedup hash | `scanner/normalizer.py` |
| Redaction | Header, cookie, URL and text sanitisation | `services/redaction.py` |
| Orchestrator | State machine, worker thread, cancellation, caps | `services/scan_service.py` |
| Monitoring | Schedules, lifecycle controls and historical comparison | `services/monitoring.py` |
| AI analyser | Prompting, retrieval, validation, persistence | `ai/analyzer.py`, `ai/llm_client.py` |
| Remediation | Advice generation, persistence and snippet non-storage | `ai/analyzer.py`, `services/remediation_store.py` |
| Resolution guides | Deterministic rule/category roadmaps built from static metadata | `services/resolution_guides.py`, `schemas/resolution.py` |
| Audit | Append-only application events with redaction | `services/audit.py`, `models/entities.py` |
| Retrieval | Keyword scorer over curated guidance | `ai/retrieval.py` |
| Reports | Context building, HTML template, PDF builder | `reports/` |
| Automatic PDF delivery | Per-browser scan queue, completion watcher, one-shot download | `frontend/src/lib/autoDownload.ts`, `components/AutoPdfWatcher.tsx` |
| Report sharing | One Share report menu with mail/social intents, native file share, summary copy and PDF download | `frontend/src/lib/share.ts`, `components/ShareReport.tsx`, `components/PdfDownloadButton.tsx` |
| API | REST endpoints and schemas | `api/`, `schemas/` |
| UI | Twelve dashboard sections, scans, findings, review, roadmap | `frontend/src/` |

---

## 3. Data model

SQLite, created on startup with `Base.metadata.create_all()`.

### `scans`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | 32-char hex | UUID4 hex, primary key |
| `target_id` | string | Bundled allow-list id (`juice-shop`) or `custom` for an authorised website |
| `target_label`, `target_url_display`, `target_url_internal` | string | Snapshot at creation time |
| `mode` | string | `passive` or `checks_only` |
| `status` | string | `queued`, `running`, `completed`, `failed`, `cancelled` |
| `created_at`, `started_at`, `finished_at` | naive UTC | Frontend appends `Z` and localises |
| `progress`, `stage` | int/string | Live progress for polling |
| `scanner_config` | JSON | Effective limits recorded for the report |
| `summary` | JSON | Severity counts, source counts, AI summary |
| `ai_status`, `ai_model` | string | Scan-level AI state |
| `warning_message`, `error_message` | text | Operator-visible explanations |
| `cancel_requested` | bool | Cooperative cancellation flag |

### `findings`

| Column | Notes |
| --- | --- |
| `id`, `scan_id` | UUID4 hex; FK with `ON DELETE CASCADE` |
| `source` | `zap` or `python` |
| `rule_id`, `title`, `category`, `endpoint`, `method` | Scanner facts |
| `severity`, `severity_rank`, `confidence` | Immutable scanner rating |
| `evidence`, `description`, `remediation` | Redacted, length-capped text |
| `reference_url`, `cwe_id`, `wasc_id`, `zap_plugin_id` | Normalised identifiers |
| `dedup_hash` | SHA-256 of source+rule+endpoint+parameter+evidence prefix |
| `human_status`, `human_notes`, `reviewed_at` | Human layer |

A unique constraint on `(scan_id, dedup_hash)` makes duplicate inserts impossible even if normalisation
misses a case.

### `ai_analyses`

One row per finding (`UNIQUE(finding_id)`), holding status, provider/model, structured interpretation,
retrieved context, raw output, error, duration and prompt version. Separating this table is what makes
"AI never overwrites scanner facts" a structural guarantee rather than a convention.

### `resources` (attack surface)

| Column | Notes |
| --- | --- |
| `id`, `scan_id` | UUID4 hex; FK with `ON DELETE CASCADE` |
| `url`, `method`, `kind` | Page, link, form, script, API, file or GraphQL candidate |
| `source` | How it was found: seed, html-link, form, script, robots, sitemap, openapi, js-extract |
| `status_code`, `content_type` | Observed response metadata when fetched |
| `parameters` | JSON list of declared/discovered parameter names |
| `requires_auth`, `sensitive`, `tested` | Coverage and risk flags |
| `notes`, `first_seen_at` | Human-readable evidence and timestamp |

Resources are merged on `(method, url)` so a link that is later fetched enriches one row instead of creating
two. The scan stores an attack-surface summary and technology fingerprints in `scanner_config`/`summary`
JSON, so reports can render them without re-crawling.

### `monitored_targets`

| Column | Notes |
| --- | --- |
| `id`, `label`, `target_id`, `target_url` | Same scope model as a scan |
| `mode`, `frequency` | `passive`/`checks_only`; `daily`/`weekly`/`monthly`/`manual` |
| `status` | `active`, `paused`, `revoked` |
| `authorization_confirmed`, `authorized_at` | Fresh attestation required at creation |
| `next_run_at`, `last_run_at`, `last_scan_id`, `last_error` | Scheduler state |
| `created_at`, `updated_at` | Audit timestamps |

Every run creates an ordinary `Scan` through `ScanService`, so findings, resources, reports and comparisons
work unchanged. A due schedule can be delayed by the single scan worker; this is reported in the UI and in
the limitations rather than hidden.

### `remediation_advice`

One row per finding, storing only the **generated** proposal: explanation, root cause, risk, steps, secure
coding guidance, before/after code, testing, verification, limitations, references, status, model and prompt
version. The optional source snippet supplied by the operator is never written to this table, the reports,
the audit log or application logs.

### `audit_logs`

Append-only application events: scan created/started/completed/failed/cancelled, monitoring
created/paused/resumed/revoked/deleted/run-now, remediation generated. Details are redacted before storage.
The log is append-only at the application layer, not tamper-proof against direct SQLite filesystem access.

---

## 4. Scan lifecycle

```text
queued ──► running ──► completed
   │          │
   │          ├──► failed       (unreachable target, ZAP error, unexpected exception)
   │          └──► cancelled    (cooperative flag at checkpoints)
   └──► (rejected 409 if another scan is active)
```

`ScanService` owns a single-thread executor for scans and a separate single-thread executor for AI triage.
`create_scan` performs scope validation synchronously (so `400` is returned immediately), persists a `queued`
row, then submits the worker. Progress is written to the database at stage boundaries; the UI polls
`GET /api/scans/{id}` every two seconds while the scan is active.

Every scan gets a wall-clock deadline of `SCAN_MAX_DURATION_SECONDS` (default **55 s**). The deadline is passed
into the Python checks, the recon crawler and the ZAP client. Each stage stops at the budget, records a warning,
and the scan still persists whatever was collected. This is what keeps a scan under one minute even when a
target is slow; partial results are explicitly labelled rather than silently guessed.

Stages reported to the UI:

1. `Validating scope`
2. `Running configuration checks`
3. `Running reconnaissance` (bounded attack surface)
4. `Starting ZAP` / `Crawling` (passive mode only)
5. `Waiting for passive scan`
6. `Collecting alerts`
7. `Normalising findings`
8. `Stored N unique findings`
9. `Completed` (with `ai_status` still `pending` when asynchronous triage is queued)
10. `Cancelled` / `Failed`

AI triage is submitted to the AI executor only after the scan row is `completed`, so a slow model cannot extend
the scan's duration or progress (see section 8).

Reconnaissance is skipped inside the orchestration when `environment="test"`; it is tested directly with a
fake fetcher so unit tests never touch the network.

Cancellation is checked between stages and inside the passive wait loop. It never kills a thread mid-write;
the worker finishes the current bounded operation, persists what it has, and marks the scan `cancelled`.

---

## 5. Scope enforcement

This is the most security-critical part of the system.

```text
bundled: target_id ──► approved_targets.json ──► ApprovedTarget
custom:  target_id=custom + target_url + authorization_confirmed=true
              │
              ▼
         build_custom_target
         ├─ require ALLOW_CUSTOM_TARGETS
         ├─ normalise to scheme://host[:port][/path-prefix]
         ├─ reject localhost, single-label and special-use names (unless ALLOW_PRIVATE_TARGETS)
         ├─ reject queries, fragments, userinfo and traversal sequences
         └─ assert_allowed_addresses(host)  (public, or private with opt-in; metadata always blocked)
                                           │
URL ──► validate_scan_url ──► scheme must match internal URL
                             ├─ host must be in allowed_hosts
                             ├─ port must equal allowed_port
                             ├─ path must match the prefix on a segment boundary (no traversal)
                             └─ no userinfo, no fragment, no backslash tricks
                                           │
                             bundled: assert_resolved_addresses (native mode)
                             custom:  assert_allowed_addresses on every request
```

Key properties:

- Bundled scans submit only `target_id` and `mode`. The host, port and paths come from the server-side
  allow-list, and the internal URL is derived from `LAB_NETWORK_MODE`.
- Custom scans add `target_url` and `authorization_confirmed`. The schema cannot express an authenticated
  arbitrary request: the URL is reduced to one scheme, host, port and path prefix, and every later request is
  re-checked against it.
- The API enforces the authorisation attestation itself (`authorization_required`), so bypassing the UI does
  not bypass the control. The attestation, timestamp, notes and private-target setting are stored in
  `scanner_config` and rendered in both reports.
- Custom targets must resolve to permitted addresses. Public addresses are always allowed. Loopback, RFC1918
  and link-local addresses require `ALLOW_PRIVATE_TARGETS=true`. Multicast, reserved and known cloud-metadata
  addresses are rejected in every configuration, at creation, when the worker starts and before every Python
  check request.
- Python checks call `validate_scan_url` **for every request**, not once per scan.
- Redirects are disabled (`allow_redirects=False`), so a 302 to another host cannot be followed by the
  Python checks.
- ZAP's spider is seeded from the same URL with `subtreeOnly=true`, and alerts outside the target host, port
  or path prefix are filtered again on collection (`_filter_zap_alerts`).
- The Compose network pins ZAP to `172.28.0.10`, limits its API to
  `localhost`/`127.0.0.1` plus `zap`/`172.28.0.*`, and publishes no port.

Residual risks for custom targets:

- **DNS rebinding.** The hostname is resolved before creation and before each request, but the connection is
  not pinned to the validated IP. A DNS answer can change between resolution and connection.
- **ZAP redirects.** The ZAP spider may follow a same-site redirect and issue a request that the Python layer
  would reject. Alerts outside the target host, port or path prefix are discarded, but the request is still
  made by ZAP inside the lab network. Custom targets should only be sites the operator trusts and controls.
- **Private-target mode.** With `ALLOW_PRIVATE_TARGETS=true`, the scanner can reach hosts on the operator's
  LAN (and, from the container, some internal services). Only enable it for an isolated staging environment;
  metadata addresses remain blocked but other internal services may still be reachable.
- **Outbound access.** Custom targets require internet access from the backend and the ZAP container. The
  bundled lab does not.

---

## 6. Normalisation and de-duplication

ZAP alerts and Python findings have different shapes. Both are converted to `UnifiedFinding`:

```text
source | rule_id | title | category | endpoint | method | parameter | attack
severity | confidence | evidence | description | remediation | refs | cwe | wasc | plugin
```

`finalise()` trims lengths, redacts text, maps severity to the canonical five levels and computes
`dedup_hash`.

Design decisions:

- **Evidence is part of the hash** so two genuinely different observations on the same endpoint are kept.
- **Endpoint is reduced to path+query**, stripping scheme/host, so equivalent URLs collapse.
- **Known duplicates are removed explicitly.** `PY-TRN-001` describes the origin, not a path, and is emitted
  once per scan (regression-tested).
- **CWE ids are stored as bare numbers**, matching ZAP, so presentation can add a single `CWE-` prefix.
- Severity ordering is a fixed map; unknown labels become `Informational` rather than silently disappearing.

---

## 7. Deterministic checks

For bundled targets, `run_custom_checks` requests up to five approved paths (currently three); for a custom
target it requests the single selected path prefix. It evaluates rule families:

| Family | Input | Guard |
| --- | --- | --- |
| Headers | HTML responses | JSON endpoints skipped for browser-only headers |
| Cookies | `Set-Cookie` list | Parsed attributes, values redacted |
| Transport | Origin scheme | One finding per scan |
| Disclosure | `Server`, `X-Powered-By`, … | Version digit heuristic |
| Caching | API/`/rest`/`/login` or cookie-bearing responses | 4xx/5xx skipped |
| Errors | 5xx and body markers | Heuristic, confidence `low/medium` |

HTTP layer (`http_get`) applies: 5 s connect / configured read timeout, `stream=True`, maximum body bytes,
no redirects, custom user agent, explicit `Session` close. Any `requests` exception becomes a structured
`HttpResponse(request_error=...)`; if **no** path succeeds, the scan fails with a clear
`TargetUnreachableError`.

Why not ZAP-only? ZAP may be absent, and deterministic checks make the scanner demonstrable in a viva while
giving repeatable evidence for header/cookie teaching points.

---

## 8. AI triage pipeline

```text
Finding (redacted)
   │
   ├─ build compact payload: rule, category, endpoint, severity, CWE, evidence excerpt
   │
   ├─ retrieve top-k guidance documents (keyword score + rule/CWE/category boosts)
   │      └─ reject documents containing instruction-like patterns
   │
   ├─ render system + user prompts (fenced untrusted data)
   │
   ├─ POST /api/chat to Ollama (JSON mode), timeout + retries
   │
   ├─ parse JSON strictly; validate enums and shapes
   │      ├─ invalid → status "failed", error stored, raw output kept
   │      └─ valid   → normalise references against the domain allow-list
   │
   └─ persist AiAnalysis (never touches Finding.severity)
```

Status semantics:

| Status | Meaning |
| --- | --- |
| `pending` | No analysis row yet |
| `completed` | Valid structured output stored |
| `partial` | Some fields missing but usable |
| `failed` | Provider responded but output was unusable |
| `unavailable` | Provider unreachable / model missing |
| `disabled` | `AI_ENABLED=false` |
| `skipped` | Cap reached or not selected |

Caps: `AI_MAX_INPUT_CHARS=6000`, `AI_MAX_RETRIEVED_DOCS=3`, `AI_MAX_FINDINGS_PER_SCAN=6`, UI bulk limit 10,
temperature 0.1. On a 1.5B CPU-only model this keeps triage bounded.

Asynchronous execution: with `AI_TRIAGE_ASYNC=true` (default), the scan is marked `completed` and its
`finished_at` is written before triage begins. The scan id and the selected findings are submitted to a separate
single-worker executor. Each completed analysis updates the finding row and, when all selected findings are
processed, the scan's `ai_status` and `summary.ai`; the scan's status, progress and timestamps are never changed
by the model. Setting `AI_TRIAGE_ASYNC=false` restores the previous blocking behaviour, which tests use for
determinism.

Consequence: an automatic PDF downloaded at scan completion may show AI as `pending`. This is accurate, and a
later download contains the finished analysis.

Prompt-injection posture: evidence and retrieved text are explicitly labelled as data, fenced, and scanned
for patterns such as "ignore previous instructions". The model has no tools and no network access; its only
effect is a stored JSON row displayed to a human.

---

## 9. Reporting

Reports are built from ORM objects **after** the scan finishes:

1. `build_report_context` counts severities/categories/sources, orders findings, computes an executive
   summary and posture score, summarises the attack surface and technology fingerprints, maps findings to
   OWASP categories and attaches methodology and limitations.
2. Jinja2 renders a self-contained HTML file (inline CSS, no scripts).
3. ReportLab renders a PDF with a cover, summary table, attack-surface section and per-finding sections.
4. Both are returned in the HTTP response and best-effort archived under `reports/`.

Safety properties:

- Autoescaping is on; evidence is escaped.
- No "passed" claim exists anywhere. A zero-finding scan states that absence of alerts is not proof of
  security.
- AI text (analysis and remediation advice) is labelled and separated; human review counts are reported
  explicitly. Stored AI advice is included only when it exists; nothing is generated at render time.
- Archive failures (`OSError`, read-only volume) are logged and do not break the download.

### Automatic PDF delivery

The download is a frontend convenience; the report endpoints are unchanged.

```text
New scan page ──► localStorage["sentinelai.autoPdf"]        (preference, per browser)
     │
     └─ scan created ──► localStorage["sentinelai.pendingPdf"] = [scanId, …]
                                  │
                       AutoPdfWatcher (mounted in Layout, 4 s poll)
                                  │
                       GET /api/scans/{id}  ──► status
                                  │
             completed ──► remove id from queue, then
                            GET /api/scans/{id}/report/pdf?download=true
             failed/cancelled ──► remove id, no download
```

- Only ids queued by this browser are polled; the watcher never enumerates the database.
- The queue entry is removed **before** the request, which makes the download exactly-once across watcher
  ticks and reloads. This was verified against scan `31c9cf14…`: one HTTP 200 request, empty queue.
- A custom event (`sentinelai:pending-pdf-changed`) keeps the queue count in sync across tabs.
- The whole flow degrades to the manual PDF link and the Reports page when the browser blocks downloads, the
  scan fails, or the page is closed before completion. Schedule-created scans are never queued.

---

## 10. Frontend architecture

- **Routing:** `react-router-dom` with twelve top-level sections plus detail routes:
  `/` (overview), `/scan/new`, `/scans`, `/live-monitor`, `/findings`, `/attack-surface`, `/ai-analyst`,
  `/remediation`, `/monitoring`, `/reports`, `/integrations`, `/settings`, and `/scans/:id`,
  `/findings/:id`.
- **Data access:** one typed `api` module wraps `fetch`, validates error shapes and exposes report URLs.
- **State:** local component state + polling; no global store is needed at this scale.
- **Polling:** scan detail polls every 2 s only while status is `queued`/`running`; the live monitor polls
  the real backend every 3 s. Pages surface API errors instead of substituting mock data.
- **Presentation:** Tailwind utility classes, small UI primitives (`Panel`, `Notice`, `ProgressBar`,
  `SeverityBadge`, `AiBadge`, `HumanBadge`) and Recharts for severity distribution. Every chart is fed from
  a backend response.
- **Shared finding components:** `ResolutionRoadmap` renders `GET /api/findings/{id}/resolution` on both the
  finding detail page and the AI remediation page, including the copy-checklist action and the notice that
  the guide adds no evidence.
- **Layout-level watcher:** `AutoPdfWatcher` is mounted once in `Layout`, so the queue is honoured from any
  section of the app rather than only while a scan page is open.
- **Report sharing:** `ShareReport` is rendered on Reports and on completed scan details. A single **Share
  report** button opens an accessible menu (`aria-haspopup`/`aria-expanded`, Escape and outside-click close)
  containing Email, Gmail, WhatsApp, Telegram, Facebook, LinkedIn, X, Copy summary, Download PDF and, where
  supported, Share file. `lib/share.ts` builds the summary text and provider URLs, respecting
  `VITE_API_BASE_URL` through `api.reportUrl`. The message is counts and links only; no finding evidence is
  read. `navigator.share` is used when available, preferring the PDF as a `File`; otherwise the browser opens
  the chosen provider's compose/share dialog.
- **PDF download:** `downloadReportPdf` fetches the report as a blob and saves it through a temporary anchor
  with the `download` attribute, which avoids browsers opening the PDF inline or ignoring a plain link. If
  fetch is blocked, it falls back to direct navigation (the endpoint still sends
  `Content-Disposition: attachment`). `PdfDownloadButton` shows a working state and reports success or the
  actual HTTP/network error. The scan-detail **PDF** button and the Reports-page **Download PDF** button use it.
- **Theme:** an external `public/theme-init.js` applies the saved theme before first paint so nginx can keep
  `script-src 'self'` (no inline script).
- **Branding and tab icon:** `index.html` links `/favicon.ico` (16/32/48/64 px), `/favicon-32.png`,
  `/favicon.svg`, `/apple-touch-icon.png` and `/site.webmanifest`, plus a `theme-color` of `#0284c7`. The assets
  live in `public/` and are generated from the sidebar shield mark: a sky-600 rounded tile with a white shield
  and a blue check. The SVG is the primary icon for modern browsers; the ICO covers older ones and the PNGs
  serve iOS/Android home-screen installs. nginx declares `application/manifest+json` for `.webmanifest`, since
  the bundled `mime.types` predates it.
- **Production:** static `dist/` served by nginx, which also proxies `/api/` to the backend and sets CSP,
  `X-Frame-Options`, `nosniff`, `Referrer-Policy` and `Permissions-Policy`.

Accessibility choices: semantic landmarks, labelled inputs, `aria-pressed` on severity toggles, visible
focus styles and colour-plus-text severity chips (not colour alone).

---

## 11. Deployment topologies

### Native

```text
Windows host
├── Juice Shop  127.0.0.1:3000
├── ZAP         127.0.0.1:8080 (optional)
├── FastAPI     127.0.0.1:8000
├── Vite dev    127.0.0.1:5173  (proxy /api → 8000)
└── Ollama      127.0.0.1:11434 (optional)
```

`LAB_NETWORK_MODE=native` resolves the target to `http://127.0.0.1:3000`.

### Docker Compose

```text
host loopback
├── 127.0.0.1:3000  sentinelai-lab ─┐
├── 127.0.0.1:8000  sentinelai-api ─┤ sentinelai-labnet 172.28.0.0/24
├── 127.0.0.1:8080  sentinelai-app ─┤   sentinelai-zap 172.28.0.10:8080 (no host port)
└── host.docker.internal:11434 ─────┘   (Ollama on the host)
```

`LAB_NETWORK_MODE=docker` resolves the target to `http://juice-shop:3000`. Images are pinned:
`bkimminich/juice-shop:v20.3.0`, `zaproxy/zap-stable:2.17.0`, `python:3.13-slim`, `node:22-alpine`,
`nginx:1.27-alpine`. The container gets `OLLAMA_BASE_URL` from `OLLAMA_DOCKER_BASE_URL` (default
`http://host.docker.internal:11434`) because a native `.env` pointing at `127.0.0.1` would otherwise
address the backend container itself.

---

## 12. Concurrency and resource control

| Control | Value | Reason |
| --- | --- | --- |
| Concurrent scans | 1 | A second crawl would exhaust 7.7 GB RAM |
| Worker threads | 1 scan executor + 1 AI executor | Predictable memory and SQLite writes; AI cannot delay scans |
| Crawl depth | 2 | Bounded discovery |
| Max requests | 150 | Bounded traffic |
| Max duration | 55 s | Wall-clock budget shared by checks, recon and ZAP |
| Response body | 512 KB | Prevent memory blow-ups |
| ZAP spider children | 5 | Bounded breadth |
| Passive wait | 40 s (also clipped by the scan budget) | Bounded queue wait |
| Recon pages | 6 (hard cap 40) | Bounded attack-surface crawl |
| Recon resources | 300 | Bounded storage and report size |
| Monitoring poll | 60 s | Low-cost scheduler tick |
| Monitoring schedules | 50 | Bounded scheduler workload |
| AI findings/scan | 6 | Bounded model time |

SQLite is used with short-lived sessions (`Database.session()` context manager). The worker opens its own
session per stage, so no session is shared across threads.

---

## 13. Trade-offs and alternatives considered

| Decision | Alternative | Why this choice |
| --- | --- | --- |
| ZAP passive rules | Hand-written active tests | Safe, well-documented, no exploit code |
| Python checks alongside ZAP | ZAP-only | Works without ZAP; deterministic teaching evidence |
| Keyword retrieval | Vector database + embeddings | Zero extra downloads, fully explainable, adequate for 16 docs |
| SQLite | PostgreSQL | No service to install; project is single-user |
| Polling | WebSockets/SSE | Simpler, robust behind nginx, plenty for 2 s updates |
| Single worker | Celery/RQ | Avoids a broker; laptop cannot run parallel crawls anyway |
| Local 1.5B model | Hosted API | Privacy, offline operation, no cost, no data egress |
| Compose | Kubernetes | Wildly disproportionate for a four-service teaching lab |

---

## 14. Attack Surface Intelligence

`scanner/recon.py` performs a bounded breadth-first crawl starting from the already validated seed URL.

```text
seed (scope-validated)
   │
   ├─ fetch with bounded size/time, no redirects
   ├─ parse HTML: links, scripts, forms, parameters
   ├─ parse well-known: robots.txt, sitemap.xml, OpenAPI/Swagger
   ├─ extract GraphQL/REST candidates from inline JavaScript
   ├─ fingerprint server/framework/language/CMS/JS library
   └─ every candidate ──► validate_scan_url ──► fetch or store
```

Design rules:

- **Same scope only.** Every discovered URL goes through `validate_scan_url` before a request is made. The
  crawler never expands to subdomains or another port.
- **Bounded.** `RECON_MAX_PAGES` (default 6, hard cap 40) and `RECON_MAX_RESOURCES` (default 300) stop the
  crawl. Warnings are recorded when a cap is reached.
- **No form submission.** Forms and parameters are recorded as surface, never submitted.
- **Honest discovery.** `robots.txt`, sitemap and OpenAPI documents are accepted only when the body matches
  the expected format. A single-page application that returns `index.html` for every path is not recorded
  as an API or discovery file. Regression tests cover this.
- **Merge, don't duplicate.** Resources are keyed by `(method, url)`; a link discovered on the seed page and
  later fetched enriches one row.
- **Fingerprint evidence.** Each technology has a confidence in `(0, 1]` and a short evidence string, for
  example Angular via `<app-root>`/`<router-outlet>` markers at 0.8.

The scan stores resources in the `resources` table and a summary (total endpoints, forms, parameters, API
endpoints, auth-required, sensitive, tested, untested, kinds, methods, technologies) for dashboards and
reports.

---

## 15. Continuous monitoring and comparison

`services/monitoring.py` owns a scheduler started in the FastAPI lifespan when `MONITORING_ENABLED=true`.

```text
scheduler tick (MONITORING_POLL_SECONDS)
   │
   ├─ select active schedules where next_run_at <= now
   ├─ for each: submit the same scope-validated scan via ScanService
   ├─ record last_scan_id, last_run_at, next_run_at, last_error
   └─ respect MONITORING_MAX_SCHEDULES and the single-scan worker
```

Lifecycle controls are explicit: create (requires `authorization_confirmed=true`), pause, resume, run now,
revoke (permanent) and delete. Revoked schedules are retained for history but are never run again.

Comparison (`GET /api/scans/{id}/compare`) uses a stable finding identity:

```text
source | rule_id | endpoint | parameter
```

The `dedup_hash` is intentionally **not** used for comparison because it includes evidence; a wording change
in evidence would otherwise appear as a resolved-plus-new pair. The comparison returns new, resolved and
persistent counts plus the posture delta. Posture is a severity-weighted aid, not a certification.

---

## 16. AI remediation assistant

`POST /api/findings/{id}/remediation` accepts optional `language`, deployment `context` and `code_snippet`.
The analyser builds a remediation prompt from the stored finding (never from invented data), validates the
JSON response and stores only the generated advice in `remediation_advice`.

```text
Finding (stored, redacted)
   │
   ├─ optional language / context / snippet (request-scoped)
   ├─ prompt template *_remediation.txt (versioned)
   ├─ Ollama structured JSON
   ├─ validate shape, sanitise reference URLs against the allow-list
   └─ persist generated advice only; snippet is discarded
```

Guardrails:

- The assistant cannot patch a system or claim a fix was applied.
- Every proposal is labelled advisory and requires human review.
- The snippet is not persisted in the database, reports, audit log or application logs. This was verified
  with a unique marker and a search of every SQLite text column.
- Unavailable/failed model output is stored as a non-success status; the finding is unchanged.
- Finding summaries expose `has_remediation`, so the UI does not request advice that does not exist.

---

## 17. Deterministic resolution roadmaps

`GET /api/findings/{id}/resolution` returns operator guidance that is independent of the AI layer:

```text
Finding (rule id or ZAP category)
   │
   ├─ exact match in RULE_GUIDES (all 14 PY-* rules)
   ├─ else match in CATEGORY_GUIDES (headers, CSRF, transport, information disclosure,
   │                                  XSS, SQLi, traversal, command execution,
   │                                  vulnerable JS, other)
   ├─ else GENERIC_GUIDE
   └─ build response: summary, 3 quick hints, 4 phases, acceptance criteria,
                      verification, pitfalls, references, checklist, notice
```

Design properties:

- Content is static rule/category metadata; the response builder receives only the finding's rule/category
  and title, never response bodies, headers or evidence. There is no path for a stored secret to be replayed
  or for the model to invent an exploit.
- The guide is generated on demand and not persisted, so it cannot drift from the rule metadata.
- `generated_from` is `rule`, `category` or `generic`; the UI shows the same data in finding detail
  (section 6) and on the AI remediation page.
- The roadmap complements the AI proposal: it is reproducible and available while Ollama is offline, whereas
  the proposal is optional, slower and explicitly advisory.
- Tests cover rule-specific output, ZAP-category mapping, the generic fallback, the 404 path and the absence
  of evidence in the response.

---

## 18. Audit and settings

`GET /api/audit` returns append-only application events with redacted details. The audit log is written from
the scan service, monitoring service and remediation store; it is not a substitute for OS-level logging.
`GET /api/settings` returns the effective non-secret configuration (limits, AI/recon/monitoring settings,
scope flags) for the Settings & audit page. Secrets such as the ZAP API key are never returned.

---

## 19. Known gaps and future work

1. **Docker Desktop dependency.** The Compose stack *was* executed and verified on this machine: four healthy
   services, a containerised passive scan (`e2084a2e26f24b5e968a63a48e330c96`, 208 s, 23 findings), AI
   triage and both reports. It still depends on Docker Desktop and its WSL distro; hosts without
   virtualisation must use the native path. ZAP remains reachable only from `labnet` with the API key.
2. **Real Ollama evaluation is small.** One real scan with `qwen2.5:1.5b-instruct` produced schema-valid
   analysis for six findings (~49 s each on CPU). Quality was plausible but not formally benchmarked, and
   the model added speculative verification advice.
3. **Authenticated scanning is not implemented.** ZAP context/authentication is not configured. The schema
   and UI anticipate login configuration, session cookies, bearer tokens and custom headers, but this release
   does not inject credentials or maintain an authenticated session. Protected pages are assessed only if
   reached unauthenticated.
4. **No user accounts or role-based access control.** There is no login, role model or tenant isolation. The
   API must remain loopback-bound; adding auth would also require CSRF handling for state-changing endpoints.
5. **No active ZAP scanning.** Only the spider and passive rules run. A controlled active mode would need a
   second explicit authorisation gate, rate limits, a kill switch and a strict policy allow-list.
6. **No connection-level IP pinning**, so a determined DNS-rebinding attack against a custom target is not
   fully excluded. The same applies to redirects followed by ZAP's spider.
7. **Monitoring shares the single scan worker**, so a due schedule can be delayed while another scan runs.
8. **The audit log is append-only at the application layer**, not tamper-proof against direct SQLite
   filesystem access.
9. **Single-language UI** (English) and no PDF accessibility tagging.
10. **Report archive has no retention policy**; files accumulate until manually removed.
11. **Automatic PDF download is browser-bound.** The queue is `localStorage`, the watcher only runs while a
    SENTINELAI page is open, and browser download policy can still block the file. Schedule-created scans are
    never auto-downloaded. The manual PDF link and the Reports page are authoritative.
12. **Resolution roadmaps are rule/category templates.** They cannot know the target's framework, deployment
    topology or real exploitability, and they are not a substitute for the AI proposal or an authorised
    human retest.
13. **The 55-second budget trades coverage for speed.** Large or slow targets can hit it and complete with
    partial results and a warning. Raise the scan/ZAP/recon caps for a thorough run, accepting a longer runtime.
14. **AI triage is asynchronous by default.** A report downloaded at the moment of completion can show AI as
    `pending`; it must be downloaded again after the background model finishes. The scan itself never waits.
15. **Report sharing is client-side.** There is no backend mail or social API. Links point at the current
    SENTINELAI origin and are only useful to someone who can reach it; provider sites may cache public links.

A natural extension is an optional ZAP active-scan mode behind an explicit second authorisation gate and a
strict allow-list of safe policies—deliberately excluded from this submission.
