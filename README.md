# SENTINELAI — Universal LLM-Assisted Automated Web Application Security Scanner

**SENTINELAI** is a university cybersecurity project that combines **OWASP ZAP passive scanning**, **deterministic Python
HTTP checks**, **bounded attack-surface reconnaissance**, **continuous monitoring** and **optional local LLM triage
(Ollama)** behind a FastAPI backend and a React/TypeScript dashboard.

The scanner assesses the **bundled OWASP Juice Shop lab** and, when the operator explicitly confirms
authorisation, **any website they are permitted to test**, supplied as a scheme, host, port and optional path prefix.
A mandatory warning dialog appears before every scan and the API independently rejects custom-target scans
without an authorisation attestation. The scanner never sends attack payloads and never claims that an
application is secure because no alert was returned.

> **Current release scope:** passive/non-destructive assessment only. Authenticated scanning, role-based access
> control and controlled active ZAP scanning are documented limitations, not hidden features (see §23).

---

## 1. Overview

| Item | Value |
| --- | --- |
| Project name | SENTINELAI — Universal LLM-Assisted Automated Web Application Security Scanner |
| Version | 1.0.0 |
| Backend | Python 3.13, FastAPI, SQLAlchemy 2, SQLite |
| Frontend | React 18, TypeScript 5.6, Vite 6, Tailwind CSS 3 |
| Scanning engine | OWASP ZAP 2.17 (spider + passive rules) and Python configuration checks |
| Reconnaissance | Bounded same-scope crawl, link/form/parameter/script/API/GraphQL/OpenAPI/sitemap/robots discovery, technology fingerprints |
| Monitoring | Persistent schedules (daily/weekly/monthly/manual), comparison and posture trends |
| AI layer | Ollama with `qwen2.5:1.5b-instruct` (optional, advisory only); analyst and remediation assistant |
| Report formats | HTML (Jinja2) and PDF (ReportLab), with attack surface, OWASP mapping and AI advice |
| Sharing | Email, Gmail, WhatsApp, Facebook, LinkedIn, X and Telegram links, plus the native share sheet and a PDF download |
| Deployment | Native Windows processes or Docker Compose |
| Tests | **173 backend tests**, TypeScript type-check, production build, live Juice Shop scans |

SENTINELAI answers one question: **can a small local language model help a human triage passive scanner
observations without ever being trusted as the source of truth?** It extends that question to attack-surface
discovery, recurring assessment and developer-facing remediation advice while keeping every AI output advisory
and every scan scope-bound.

To keep that answer honest, every finding carries three independent layers:

1. **Scanner detected** — what ZAP or the Python checks actually recorded, with evidence.
2. **AI assessed** — an advisory interpretation by a local model, clearly labelled and allowed to be wrong.
3. **Human verified** — a reviewer decision stored separately, the only layer that can mark a finding
   confirmed.

---

## 2. Key features

- **Scope-controlled scanning.** Bundled targets come from a server-side allow-list
  (`config/approved_targets.json`). An operator may also submit an explicitly authorised website as the
  `custom` target; the UI shows a blocking authorisation warning, and the API refuses the scan unless
  `authorization_confirmed` is true. Custom input is normalised to one scheme, host, port and path prefix,
  so a site on a non-standard port, a subdirectory or a public IP address can be scanned while queries,
  fragments, credentials and out-of-scope paths are rejected. DNS is resolved before creation and again
  before every request.
- **Passive only.** ZAP runs a bounded spider and its passive rules; the Python checks issue a handful of
  `GET` requests to approved paths. No injection, brute force, authentication bypass or destructive method.
- **Scans finish in under 60 seconds.** A 55-second wall-clock budget covers the Python checks,
  reconnaissance and ZAP. Spider breadth, crawler pages and the passive wait have matching conservative
  defaults, and the budget is passed into each stage so it also holds for slow targets. When it expires the
  scan completes with explicit partial-result warnings instead of hanging.
- **AI triage never blocks the scan.** Triage runs in a separate worker after the scan reaches `completed`
  and updates the same record (`ai_status` moves from `pending` to `completed`, `partial`, `unavailable` or
  `failed`). On the bundled lab a passive scan completes in about 14 seconds and a checks-only scan in about
  2 seconds, while AI analysis continues in the background.
- **Works without AI.** When Ollama is absent the scan still completes, findings are stored, and the AI
  layer is marked `unavailable`. Reports state that AI triage was skipped.
- **Separate severities.** The original scanner severity is immutable. An AI severity recommendation is
  stored beside it and never replaces it.
- **Deterministic checks.** Fourteen rules across six families cover security headers, cookie attributes,
  transport scheme, information disclosure, caching and error handling.
- **Attack Surface Intelligence.** A bounded, same-scope crawler records pages, links, forms, parameters,
  scripts, robots.txt/sitemap entries, OpenAPI/Swagger documents, GraphQL candidates and technology
  fingerprints with confidence and evidence. Discovery never expands the authorised host, port or path prefix,
  and SPA fallbacks are not mistaken for real API documents.
- **Deep discovery profile.** An optional per-scan depth adds a wider crawl, same-origin JavaScript bundle
  parsing, a short curated endpoint list, query-string parameter inventory and a single CORS observation — all
  plain GETs inside the same scope and the same wall-clock budget.
- **Continuous monitoring.** Persistent daily, weekly, monthly or manual schedules re-run the same authorised
  assessment, require a fresh authorisation attestation, and can be paused, resumed or permanently revoked.
  Each run is a normal scan, so history is preserved.
- **Historical comparison.** A stable finding identity (`source|rule_id|endpoint|parameter`) separates new,
  resolved and persistent findings between consecutive runs and reports the posture delta.
- **AI Security Analyst.** Explains stored findings, assesses false-positive likelihood, explains business
  impact, groups related issues and produces executive summaries from validated JSON. It cannot create findings
  or overwrite scanner severity.
- **AI Remediation Assistant.** Produces an explanation, root cause, risk, step-by-step fix, secure-coding
  guidance, before/after illustrative code, testing and verification steps. Source snippets submitted for
  analysis are sent to the model but never stored, reported or logged. Nothing is applied automatically.
- **Deterministic resolution roadmaps.** Every finding also has a rule/category-based fix roadmap with three
  quick hints, four phases (prepare, fix, verify, prevent), acceptance criteria, verification steps, common
  pitfalls and authoritative references. It is generated from local rule metadata, so it works when Ollama is
  unavailable and never replays evidence or invents an exploit.
- **Automatic PDF delivery.** A saved per-browser preference queues each newly started scan; while any
  SENTINELAI page is open, the PDF is downloaded once when the scan completes. Failed or cancelled scans are
  skipped, and a toast confirms the download.
- **Report sharing.** The Reports page and every completed scan detail expose prepared Email, Gmail,
  WhatsApp, Facebook, LinkedIn, X and Telegram links, a native share-sheet action that can attach the PDF,
  a copy-summary action and a PDF download. The message contains counts, the scan id and a report link, never
  evidence. Sharing is always an explicit operator action; nothing is sent automatically. Because the lab is
  loopback-bound, the links only work for someone who can reach this host, so external email should attach the
  PDF.
- **Professional reporting.** HTML and PDF reports include authorisation, scope, methodology, technology
  fingerprints, attack-surface summary, severity classification, CVSS where justified, OWASP mapping,
  detailed evidence, AI analysis, remediation advice, limitations and timestamps.
- **Twelve-section dashboard.** Overview, New Scan, Scan History, Live Scan Monitor, Vulnerability Management,
  Attack Surface, AI Security Analyst, AI Remediation, Continuous Monitoring, Reports, Integrations and
  Settings & Audit. Every figure is read from backend data; there are no placeholder charts.
- **Audit trail.** Append-only scope-sensitive events (scan created/completed/failed/cancelled, monitoring
  actions, remediation generation) are stored with redacted details and exposed through `/api/audit`.
- **Lightweight RAG.** Sixteen attributed security-guidance documents are retrieved by transparent keyword
  scoring; no vector database or remote embedding service is required.
- **Audit-friendly reports.** HTML and PDF reports include scope, methodology, per-finding evidence,
  limitations and an explicit statement that absence of alerts is not proof of security.
- **Operational guardrails.** One scan at a time (`409 Conflict`), request caps, time caps, response-size
  caps, no redirect following, and secret redaction before storage.
- **Deployable.** Non-root backend container, strict nginx CSP, ZAP with no published port, and a private
  Compose network.
- **Branded tab.** The app ships a shield favicon in sky blue (SVG, ICO and PNG sizes), an Apple touch icon and
  a web manifest, so the browser tab, bookmarks and home-screen shortcuts show the SENTINELAI mark instead of a
  blank page icon.

---

## 3. What this tool does **not** do

- It does **not** prove an application is secure. A scan with zero findings only means the configured
  passive checks did not observe their target conditions in the traffic that was crawled.
- It does **not** exploit anything, so it cannot establish exploitability.
- It does **not** scan systems without authorisation. For custom targets it scans one host, port and path
  prefix at a time. Cloud-metadata endpoints are always rejected; private, loopback and link-local addresses
  are rejected unless the operator explicitly sets `ALLOW_PRIVATE_TARGETS=true`. Redirects to other hosts
  and path traversal are rejected.
- It does **not** authenticate, so pages behind a login are only assessed if the crawler reaches them
  unauthenticated. Authenticated scanning (login flows, session-cookie/bearer-token injection, session
  expiration handling) is designed for but **not implemented** in this release; see §23.
- It does **not** implement user accounts or role-based access control. It is a single-operator teaching
  platform, not a multi-tenant service.
- It does **not** run ZAP active attacks. Only the ZAP spider and passive rules are used; there is intentionally
  no "active", "attack" or "full" mode.
- It does **not** treat LLM output as evidence. AI text is an interpretation, never a confirmation.
- It does **not** test business-logic flaws or access-control issues that require multiple accounts or
  authenticated sessions.
- It does **not** claim that a clean report is a security certificate. A clean passive scan means the
  configured checks observed nothing in the traffic they reached.

---

## 4. Architecture

```mermaid
flowchart LR
    subgraph Browser
        UI["React + TypeScript<br/>Vite / nginx"]
    end

    subgraph Backend["FastAPI backend (127.0.0.1:8000)"]
        API["REST API"]
        ORCH["Scan orchestrator<br/>single worker"]
        RECON["Bounded recon<br/>attack surface"]
        CHECKS["Deterministic<br/>Python checks"]
        NORM["Normaliser +<br/>deduplication"]
        AI["AI analyst +<br/>remediation"]
        RAG["Keyword retrieval<br/>16 guidance docs"]
        MON["Monitoring<br/>scheduler"]
        REP["HTML / PDF<br/>reports"]
        AUDIT["Audit log"]
    end

    subgraph Storage
        DB[("SQLite<br/>scans, findings, resources,<br/>analyses, schedules, audit")]
        FS["reports/ + data/"]
    end

    subgraph Lab["Private lab network"]
        ZAP["OWASP ZAP 2.17<br/>spider + passive"]
        JS["OWASP Juice Shop<br/>:3000"]
    end

    OLLAMA["Ollama on host<br/>qwen2.5:1.5b-instruct"]

    UI -->|"/api"| API
    API --> ORCH
    ORCH --> ZAP
    ORCH --> CHECKS
    ORCH --> RECON
    ZAP --> JS
    CHECKS --> JS
    RECON --> JS
    ORCH --> NORM --> DB
    NORM --> AI
    AI --> RAG
    AI -. optional .-> OLLAMA
    MON --> ORCH
    API --> MON
    ORCH --> AUDIT --> DB
    API --> REP
    REP --> DB
    REP --> FS
```

**Request flow:** the UI posts `{target_id, mode}` for the bundled lab or
`{target_id: "custom", target_url, authorization_confirmed: true, mode}` for an authorised website → the
orchestrator resolves and re-validates scope → ZAP crawls and passively analyses, or the Python checks fetch
safe paths → bounded reconnaissance maps same-scope pages, forms, parameters, scripts and API documents →
every observation is normalised, redacted and de-duplicated → findings and discovered resources are stored →
optional AI triage/remediation runs on a capped subset → monitoring schedules can re-run the same authorised
assessment → HTML/PDF reports are rendered from stored data only.

**Monitoring flow:** the scheduler wakes on a configured interval, finds due schedules whose authorisation is
still valid, submits the same scope-validated scan through the normal orchestrator, and records the result. A
comparison then uses stable finding identity to classify new, resolved and persistent findings.

A deeper design discussion is in [`PROJECT_ARCHITECTURE.md`](PROJECT_ARCHITECTURE.md).

---

## 5. Repository layout

```text
llm-web-security-scanner/
├── backend/
│   ├── app/
│   │   ├── ai/              # LLM client, prompts, retrieval, analyst, remediation
│   │   ├── api/             # system, scans, findings, monitoring, audit
│   │   ├── models/          # SQLAlchemy entities (scans, findings, resources, schedules)
│   │   ├── reports/         # HTML template and ReportLab PDF builder
│   │   ├── scanner/         # scope guard, ZAP client, checks, recon, normaliser
│   │   ├── schemas/         # Pydantic request/response models
│   │   ├── services/        # orchestration, monitoring, remediation, resolution guides, redaction
│   │   ├── config.py        # typed settings (.env aware)
│   │   └── main.py          # application factory
│   ├── tests/               # 522 pytest tests
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/      # layout, tables, charts, UI primitives, PDF watcher, roadmap
│   │   ├── lib/             # typed API client, formatters, types, auto-download queue
│   │   └── pages/           # 12 dashboard sections plus scan/finding detail
│   ├── nginx.conf
│   ├── .dockerignore
│   └── Dockerfile
├── config/approved_targets.json
├── knowledge_base/security_guidance.json
├── scripts/                 # PowerShell helpers (docker-up.sh for macOS/Linux)
├── docs/
│   ├── README.md            # documentation index
│   ├── INSTALLATION.md      # install and verification guide
│   └── DELIVERY_REPORT.md   # final report, sections A-M
├── compose.yaml
├── .dockerignore
├── .env.example
├── PROJECT_ARCHITECTURE.md
└── README.md
```

---

## 6. Technology stack

| Layer | Choice | Why |
| --- | --- | --- |
| API | FastAPI + Pydantic v2 | Typed request/response models and automatic OpenAPI docs |
| Persistence | SQLAlchemy 2 + SQLite | Zero-administration storage suitable for a single-user lab |
| Scanning | OWASP ZAP 2.17 (passive) | Mature passive rules; no custom attack code required |
| Checks | `requests` | Bounded, non-redirecting `GET` requests with explicit limits |
| AI | Ollama + `qwen2.5:1.5b-instruct` | Fully local, small enough for a 7.7 GB laptop |
| Retrieval | Custom keyword scorer | Transparent, debuggable, no vector store or downloads |
| Reports | Jinja2 + ReportLab | Deterministic offline artefacts |
| UI | React + TypeScript + Vite + Tailwind | Fast dev loop and a static production bundle |
| Packaging | Docker Compose | Reproducible four-service lab |

---

## 7. Prerequisites

| Requirement | Minimum | Verified on this machine |
| --- | --- | --- |
| Windows | 10/11 | Windows 11 Pro, build 10.0.26300 |
| RAM | 8 GB recommended | 7.7 GB (AI triage capped to 6 findings/scan) |
| Disk | ~2 GB + images | 412 GB free |
| Python | 3.11–3.13 | 3.13.15 |
| Node.js | 20+ | v26.13.0 (per-user ZIP install) |
| Docker Desktop | 4.x with WSL2 | **4.97.0 installed + WSL 3.0.3**; engine and Compose stack verified (see §11) |
| OWASP ZAP | 2.14+ | **2.17.0 installed** per-user (see §12.2) |
| Java for ZAP | 17+ | Temurin 17.0.20.1 |
| Ollama | current | **0.40.13 installed**, `qwen2.5:1.5b-instruct` (986 MB) |
| OWASP Juice Shop | 20.3.0 | installed and running on `127.0.0.1:3000` |

> **Important:** Docker Desktop 4.97.0 (CLI/server 29.9.2, Compose v5.6.1) runs on the WSL 2 backend
> (WSL 3.0.3) after the post-install reboot activated the VM Platform. `docker info` succeeds and the full
> Compose stack has been executed: four healthy services, a real passive scan, AI triage and both reports.
> Juice Shop, ZAP, Ollama with a real model, the backend and reports are installed and have been executed in
> both native and Docker modes. To switch to containers run `.\scripts\start-docker.ps1`,
> `.\scripts\stop-native.ps1` (frees ports 3000/8080), then `.\scripts\start-lab.ps1 -Mode docker`.
> See §21 for the exact verification matrix.

---

## 8. Quick start

### 8.1 Docker Compose (recommended — any OS, no Python or Node needed)

The only prerequisite is Docker Desktop (Windows/macOS) or Docker Engine with Compose v2 (Linux).
Everything else — Python, Node, nginx, ZAP and Juice Shop — runs in containers.

```powershell
cd C:\Users\lenovo\llm-web-security-scanner
.\scripts\start-lab.ps1
```

On macOS or Linux:

```sh
./scripts/docker-up.sh
```

The script:

1. starts Docker Desktop if the engine is not running (Windows);
2. creates `.env` with a random `ZAP_API_KEY` on first run, or replaces the
   `replace-with-a-random-hex-string` placeholder;
3. builds the backend and frontend images (`.dockerignore` keeps the build
   context small, so it does not upload `.venv`, `node_modules` or scan data);
4. starts Juice Shop, ZAP, the API and the UI, then waits until they answer.

| URL | Service |
| --- | --- |
| <http://127.0.0.1:8080> | SENTINELAI UI (nginx) |
| <http://127.0.0.1:8000/docs> | API / Swagger |
| <http://127.0.0.1:3000> | OWASP Juice Shop lab |

The first run downloads about 1.4 GB of images and takes a few minutes; later runs start in seconds.
Stop with `docker compose down` (scan history stays in `data\` and reports in `reports\`); recreate the
containers with `.\scripts\start-lab.ps1 -Reset`.

> The third-party images are published for `linux/amd64`. Docker Desktop runs them under emulation on a CPU
> without a matching build (for example Apple silicon), which works but is slower.

Verified on this machine: from a `.env` copied straight out of `.env.example` (placeholder `ZAP_API_KEY`),
`.\scripts\start-lab.ps1` generated a real key, recreated ZAP and the backend, and all four services reached
`healthy`; a `checks_only` + `deep` scan then completed with 6 findings.

AI is optional. Without Ollama the stack still starts and every scan completes; `/api/health` simply reports
`ai.available: false`. To enable it, install Ollama and pull a model, then start the stack again — the
container reaches a loopback-only Ollama through `host.docker.internal` (see §11).

Equivalent manual commands:

```powershell
Copy-Item .env.example .env      # set ZAP_API_KEY to a random hex string
docker compose up -d --build
docker compose ps
```

### 8.2 Windows native (Python + Node)

The project already contains a prepared `.venv` on this machine. From the project root:

```powershell
cd C:\Users\lenovo\llm-web-security-scanner

# Terminal 1 — API on http://127.0.0.1:8000
.\scripts\start-backend.ps1

# Terminal 2 — UI on http://127.0.0.1:5173
.\scripts\start-frontend.ps1
```

Open <http://127.0.0.1:5173>. The dashboard loads even with no target running; scans require Juice Shop
(§12) and, for the `passive` mode, ZAP (§13).

On a fresh clone, run setup once:

```powershell
.\scripts\setup.ps1            # creates .venv, pip installs, npm ci
.\scripts\setup.ps1 -SkipFrontend
```

If PowerShell blocks script execution:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

### Why `npm.cmd` appears in the scripts

This machine uses a per-user Node.js ZIP at
`C:\Users\lenovo\AppData\Local\tools\node-v26.13.0-win-x64`. The PowerShell execution policy blocks
`npm.ps1`, so the scripts call `npm.cmd` through `cmd /c` and prepend the Node directory to `PATH` for that
process only. No machine-wide PATH change is required.

---

## 9. Manual installation, step by step

### 9.1 Python environment

```powershell
cd C:\Users\lenovo\llm-web-security-scanner
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

Verify:

```powershell
cd backend
..\.venv\Scripts\python.exe -c "import app.main; print(app.main.APP_VERSION)"
```

### 9.2 Node.js and the frontend

Install Node.js LTS from <https://nodejs.org/en/download> (or use the per-user ZIP). Then:

```powershell
cd C:\Users\lenovo\llm-web-security-scanner\frontend
npm.cmd ci
npm.cmd run build
```

If `npm.ps1 cannot be loaded because running scripts is disabled`, use `npm.cmd` as shown, or open a new
terminal after installing Node.

### 9.3 Configuration file

```powershell
cd C:\Users\lenovo\llm-web-security-scanner
Copy-Item .env.example .env
```

Generate a ZAP key and put it in `.env`:

```powershell
-join ((48..57) + (97..102) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
```

`.env` is git-ignored and must never be committed.

### 9.4 Start the services

```powershell
.\scripts\start-backend.ps1     # http://127.0.0.1:8000/docs
.\scripts\start-frontend.ps1    # http://127.0.0.1:5173
```

---

## 10. Configuration reference

All settings are read from environment variables, then `.env`, then defaults in
`backend/app/config.py`. Environment variables win over `.env`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `ENVIRONMENT` | `development` | `development`, `test` or `production` |
| `LOG_LEVEL` | `INFO` | Python log level |
| `LAB_NETWORK_MODE` | `native` | `native` → `127.0.0.1:3000`; `docker` → `juice-shop:3000` |
| `ALLOW_CUSTOM_TARGETS` | `true` | Permit explicitly authorised websites in addition to the bundled lab |
| `ALLOW_PRIVATE_TARGETS` | `false` | Permit private/loopback/link-local custom targets (staging hosts); metadata addresses stay blocked |
| `CORS_ORIGINS` | Vite origins | Comma-separated allowed browser origins |
| `DATABASE_URL` | empty | Empty → `data/scanner.db` |
| `DATA_DIR` / `REPORTS_DIR` | empty | Empty → `./data` and `./reports` |
| `ZAP_BASE_URL` | `http://zap:8080` | ZAP API base URL |
| `ZAP_API_KEY` | empty | Enables ZAP integration when set |
| `ZAP_TIMEOUT_SECONDS` | `30` | Per-call ZAP timeout |
| `ZAP_SPIDER_MAX_CHILDREN` | `5` | Spider breadth cap |
| `ZAP_PASSIVE_WAIT_SECONDS` | `40` | Maximum wait for the passive queue |
| `REQUEST_TIMEOUT_SECONDS` | `10` | Python check timeout |
| `MAX_RESPONSE_BYTES` | `512000` | Response body cap |
| `SCAN_MAX_DURATION_SECONDS` | `55` | Wall-clock budget for checks, recon and ZAP; the scan completes with a warning when it is reached |
| `SCAN_MAX_REQUESTS` | `150` | Crawl/request cap |
| `SCAN_CRAWL_DEPTH` | `2` | Crawl depth cap |
| `SCAN_MAX_CONCURRENCY` | `2` | Worker concurrency |
| `AI_ENABLED` | `true` | Set `false` to skip all AI work |
| `AI_TRIAGE_ASYNC` | `true` | Run AI triage after the scan completes; `false` makes the scan wait for the model |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Native Ollama; Docker uses `host.docker.internal` |
| `OLLAMA_MODEL` | `qwen2.5:1.5b-instruct` | Must match an installed model |
| `OLLAMA_TIMEOUT_SECONDS` | `120` | Per-request timeout |
| `OLLAMA_MAX_RETRIES` | `2` | Retries on transient failures |
| `AI_MAX_INPUT_CHARS` | `6000` | Prompt evidence cap |
| `AI_MAX_RETRIEVED_DOCS` | `3` | RAG documents per analysis |
| `AI_MAX_FINDINGS_PER_SCAN` | `6` | Triage cap that protects a small laptop |
| `AI_TEMPERATURE` | `0.1` | Low temperature for stable structure |
| `RECON_ENABLED` | `true` | Enable bounded attack-surface discovery |
| `RECON_MAX_PAGES` | `6` | Maximum pages fetched by the standard crawler (hard-capped at 40) |
| `RECON_MAX_RESOURCES` | `300` | Maximum discovered resources retained (standard) |
| `DEEP_RECON_MAX_PAGES` | `25` | Crawl cap for the deep profile (hard-capped at 40) |
| `DEEP_RECON_MAX_RESOURCES` | `800` | Resource cap for the deep profile |
| `DEEP_SCAN_MAX_REQUESTS` | `300` | Request cap for the deep profile |
| `DEEP_MAX_CONCURRENCY` | `4` | Worker concurrency for the deep profile |
| `DEEP_JS_ASSETS` | `10` | JavaScript bundles fetched and parsed (deep only) |
| `DEEP_DISCOVERY_PATHS` | `14` | Curated endpoint probes from the fixed list (deep only) |
| `DEEP_DISCOVERY_ENABLED` | `true` | Set `false` to keep deep crawl/JS analysis without the curated probes |
| `MONITORING_ENABLED` | `true` | Enable the background scheduler |
| `MONITORING_POLL_SECONDS` | `60` | Scheduler wake interval |
| `MONITORING_MAX_SCHEDULES` | `50` | Maximum stored schedules |
| `REPORT_AUTHOR` / `REPORT_ORGANISATION` | generic | Report cover metadata |

The approved target lives in `config/approved_targets.json`:

```json
{
  "id": "juice-shop",
  "docker_url": "http://juice-shop:3000",
  "native_url": "http://127.0.0.1:3000",
  "display_url": "http://localhost:3000",
  "allowed_hosts": ["juice-shop", "localhost", "127.0.0.1"],
  "allowed_port": 3000,
  "allowed_path_prefixes": ["/"],
  "safe_check_paths": ["/", "/rest/products/search?q=apple", "/api/Products"]
}
```

Do not add third-party hosts to this file unless you hold written authorisation.

### 10.1 Authorised custom websites

The **New scan** page can also scan a website you own or have written permission to test. Enter a domain
such as `example.com`, a custom port and path such as `https://example.com:8443/admin`, or a public IP
address (bare domains default to `https://`) and confirm the authorisation warning that opens before the
scan starts. The API accepts this only as:

```json
{
  "target_id": "custom",
  "target_url": "https://example.com",
  "mode": "passive",
  "authorization_confirmed": true,
  "authorization_notes": "optional ticket or permission reference"
}
```

Server-side rules for `custom`:

- `authorization_confirmed` must be `true`; otherwise the request is rejected with `400`.
- The input is normalised to one scheme, host, port and path prefix. Query strings, fragments, embedded
  credentials and traversal sequences are rejected. Any port in `1–65535` is accepted; the default is
  `443` for `https` and `80` for `http`.
- A bare domain defaults to `https://`. Paths act as a prefix scope: `/app` covers `/app` and `/app/...`
  but not `/apple` or `/administrator`.
- Public IP literals are accepted. `localhost`, single-label names, special-use suffixes such as `.local`
  and `.internal`, and private/loopback/link-local addresses are rejected unless
  `ALLOW_PRIVATE_TARGETS=true` is set by the operator. Cloud-metadata addresses are always refused.
- The hostname is resolved before the scan is queued and again before each request. Every answer must be
  public (or permitted private, with the opt-in); multicast, reserved and cloud-metadata addresses are
  refused even then.
- The authorisation attestation, timestamp, optional notes and the private-target setting are stored in
  `scanner_config` and reproduced in the HTML/PDF report.
- Set `ALLOW_CUSTOM_TARGETS=false` to disable custom targets entirely.

The scan remains passive and non-destructive. Only the selected path prefix is used for the deterministic
Python checks; ZAP may discover additional same-site URLs below that prefix through its bounded spider.

---

## 11. Running the lab with Docker Compose

> **Status: verified end-to-end.** Docker Desktop 4.97.0 (CLI/server 29.9.2, Compose v5.6.1) runs on the
> WSL 2 backend (WSL 3.0.3, `docker-desktop` distro, default version 2) after the post-install reboot that
> activated the VM Platform. `docker compose config --quiet` exits 0, all four services reach `healthy`,
> and a real passive scan through the containerised stack completed with AI triage.

Verified results (2026-10-31):

| Check | Result |
| --- | --- |
| `docker info` | Server `29.9.2`, Docker Desktop 4.97.0, context `desktop-linux` |
| `docker compose version` | `v5.6.1` |
| `docker compose ps` | all four services `healthy` |
| `GET http://127.0.0.1:8080/api/health` | `status=ok`, `zap=true`, `ai=true`, `db=true` |
| Passive scan `e2084a2e26f24b5e968a63a48e515c96` | `completed`, 208 s (05:35:08 → 05:38:36), 23 findings (17 medium, 3 low, 3 informational) |
| AI triage in Docker mode | `completed`, 6/6 capped findings, model `qwen2.5:1.5b-instruct` |
| Reports via nginx proxy | HTML 70,427 B, PDF 38,117 B with `%PDF-` signature |
| Human review in Docker mode | `PATCH /api/findings/{id}/review` → `confirmed`, scanner severity unchanged |
| Stop/start cycle | `stop-lab.ps1` → `start-lab.ps1 -Mode docker -NoBuild` → four `healthy`; scan history persisted |

Start the engine and the stack:

```powershell
.\scripts\start-docker.ps1       # launches Docker Desktop and waits for the engine
docker info
docker compose version
.\scripts\start-lab.ps1          # default mode is docker; creates .env if missing
```

On the very first launch Docker Desktop asks you to accept its subscription agreement; accept it once and
wait for “Engine running”. If the CLI reports `access denied`, add your account to the local
`docker-users` group and sign out/in.

**Ollama in Docker mode (verified):** the backend container reaches the loopback-only Ollama on the host
through `host.docker.internal`, so no rebind is needed. The container-oriented value comes from
`OLLAMA_DOCKER_BASE_URL` (default `http://host.docker.internal:11434`) and Compose overrides
`OLLAMA_BASE_URL`, which keeps the native value in `.env`. If `/api/health` ever shows `ai.available:
false` in the Compose stack, rebind Ollama on the host and restart it:

```powershell
[Environment]::SetEnvironmentVariable('OLLAMA_HOST', '0.0.0.0:11434', 'User')
# stop and start Ollama (tray icon or `ollama serve`)
```

Binding to all interfaces exposes an unauthenticated API to your LAN if the firewall allows it; restrict
port 11434 to the Docker/WSL network or revert to `127.0.0.1` after the lab. The scanner still completes
scans without AI.

The first start downloads about **1.4 GB** of images (ZAP alone is ~1.15 GB). Two Compose defects were
found and fixed during the first real run:

1. **Juice Shop healthcheck** — the image is distroless and has no `/bin/sh`, so `CMD-SHELL` failed with
   `stat /bin/sh: no such file or directory`. The healthcheck now invokes the bundled
   `/nodejs/bin/node` directly.
2. **ZAP API allow-list** — ZAP applies `api.addrs` to both the request `Host` header and the source
   address. Allowing only `172.28.0.*` rejected the image's own `localhost` healthcheck; allowing only
   loopback rejected the backend. The final regex is
   `(localhost|127\.0\.0\.1|zap|172\.28\.0\.[0-9]+)(:[0-9]+)?`, still with no host port.

1. Install Docker Desktop with the WSL2 backend:
   <https://docs.docker.com/desktop/setup/install/windows-install/>
2. Start Docker Desktop and confirm `docker version` works.
3. Run `.\scripts\start-lab.ps1` — it creates `.env` from `.env.example` and fills in a random `ZAP_API_KEY`.

```powershell
cd C:\Users\lenovo\llm-web-security-scanner
.\scripts\start-lab.ps1          # builds and starts all four services
```

or manually:

```powershell
docker compose up -d --build
docker compose ps
docker compose logs -f backend
```

| Service | Container | Image | Host port | Notes |
| --- | --- | --- | --- | --- |
| `juice-shop` | `sentinelai-lab` | `bkimminich/juice-shop:v20.3.0` | `127.0.0.1:3000` | Intentionally vulnerable lab |
| `zap` | `sentinelai-zap` | `zaproxy/zap-stable:2.17.0` | **none** | API reachable only from `sentinelai-labnet` |
| `backend` | `sentinelai-api` | `sentinelai-api:local` (from `backend/Dockerfile`) | `127.0.0.1:8000` | Non-root uid 10001 |
| `frontend` | `sentinelai-app` | `sentinelai-app:local` (from `frontend/Dockerfile`) | `127.0.0.1:8080` | nginx + CSP |

The Compose project is named **`sentinelai`**, so Docker Desktop shows one group with four containers:
`sentinelai-app` (the UI you open), `sentinelai-api`, `sentinelai-lab` and `sentinelai-zap`. Images built
locally are tagged `sentinelai-app:local` and `sentinelai-api:local`, which keeps the Images tab free of
generic `llm-web-security-scanner-*` names.

Open <http://127.0.0.1:8080>.

Network design:

- Compose network `sentinelai-labnet` uses the fixed subnet `172.28.0.0/24`.
- ZAP is pinned to `172.28.0.10`; its API allow-list accepts only `localhost`/`127.0.0.1` (image
  healthcheck) and `zap`/`172.28.0.*` (backend on `sentinelai-labnet`) — never `.*`.
- ZAP publishes **no** host port, so the API cannot be reached from the LAN or the internet.
- Juice Shop, the API and the UI bind to `127.0.0.1` only.

Stop and reset:

```powershell
.\scripts\stop-lab.ps1            # stop containers, keep data
.\scripts\stop-lab.ps1 -PurgeData # also delete the SQLite DB and reports
```

Switching from the native lab to Compose: stop the native services first, because they hold ports 3000 and
8080:

```powershell
.\scripts\stop-native.ps1 -WhatIf  # list the exact processes
.\scripts\stop-native.ps1          # stop backend, ZAP and Juice Shop; Ollama keeps running
```

> The `deploy.resources.limits` entries are advisory under plain Compose; they document intended memory
> caps for a laptop (Juice Shop 1 GB, ZAP 1.2 GB, backend 512 MB, frontend 128 MB).

### 11.1 Hosting the project on GitHub

Repository: <https://github.com/SadafAAnsari/LLM-web-scanning-Tool-> (public).
The repository ships two workflows and an image overlay so GitHub becomes the source of truth and the
container registry:

| File | What it does |
| --- | --- |
| `.github/workflows/ci.yml` | Runs the 522 backend tests, `tsc --noEmit` + `vite build`, and `docker compose config` on every push and pull request |
| `.github/workflows/publish.yml` | Builds `sentinelai-api` and `sentinelai-app` on `main`/tags and pushes `ghcr.io/<owner>/sentinelai-api:latest` and `:sha` to the GitHub Container Registry |
| `compose.ghcr.yaml` | Overlay that runs the published images instead of building locally |

One-time setup:

```powershell
# 1. Create an empty repository on github.com (no README, no .gitignore).
# 2. From the project root:
git init
git add .
git commit -m "SENTINELAI: passive LLM-assisted web security scanner"
git branch -M main
git remote add origin https://github.com/<owner>/<repo>.git
git push -u origin main
```

The first push to `main` starts **CI** and **Publish container images**. When the publish job finishes,
the two packages appear under the repository's **Packages** (or the owner's profile → Packages). A package
published to a public repository is public by default; if an older package is still private, open
*Package settings → Danger Zone → Change visibility → Public* (or authenticate with a token that has
`read:packages`, as shown below).

Run the published images on any machine with Docker (no clone of the source needed beyond these files).
GHCR names are lowercase, so this repository's owner is `sadafaansari`:

```powershell
# .env with ZAP_API_KEY is still required
$env:GHCR_OWNER = "sadafaansari"
docker compose -f compose.yaml -f compose.ghcr.yaml up -d
```

```sh
GHCR_OWNER=sadafaansari docker compose -f compose.yaml -f compose.ghcr.yaml up -d
```

If a pull is denied because a package is still private, authenticate once with a personal access token
that has `read:packages`:

```powershell
$env:CR_PAT | docker login ghcr.io -u sadafaansari --password-stdin
```

Pin a release with `GHCR_TAG=v1.0.0` (the publish workflow also tags `v*` pushes with their semver).
`docker compose -f compose.yaml -f compose.ghcr.yaml pull` updates an existing deployment.

> GitHub hosts the **code and the images**, not a long-running server. To get a browser-accessible instance
> without a local machine, open the repository in a Codespace with the Docker-in-Docker feature and run the
> same `docker compose up -d --build` command there, then forward port 8080.

---

## 12. Running the lab natively (without Docker)

### 12.1 Juice Shop

Option A — official Windows release (no admin rights, ~129 MB download):

1. Download
   <https://github.com/juice-shop/juice-shop/releases/download/v20.3.0/juice-shop-20.3.0_node26_win32_x64.zip>
   (matches Node 26; the `node22` build also exists).
2. Extract the archive to `%LOCALAPPDATA%\tools\juice-shop-20.3.0`. The release does **not** contain a
   `.exe`; it is a compiled Node application. Unzip with `Expand-Archive` or Explorer, because `tar.exe`
   skips some entries in this archive and leaves an incomplete tree.
3. Start it with the helper script (it locates Node, starts `node build/app.js` on loopback and waits for
   the storefront):

```powershell
.\scripts\start-juice-shop.ps1
```

Manual equivalent:

```powershell
cd "$env:LOCALAPPDATA\tools\juice-shop-20.3.0"
node build/app.js
```

4. Confirm <http://127.0.0.1:3000> loads and shows the “OWASP Juice Shop” title.

Option B — from source:

```powershell
git clone https://github.com/juice-shop/juice-shop.git
cd juice-shop
npm.cmd install
npm.cmd start
```

Keep Juice Shop bound to localhost. Never expose it to a network.

### 12.2 ZAP (only needed for the `passive` mode)

ZAP needs Java 17+. A no-admin installation uses the Temurin JDK and the Crossplatform ZIP:

1. Install Temurin JDK 17 and extract it to `%LOCALAPPDATA%\tools\jdk-17`
   (<https://adoptium.net/temurin/releases/?version=17>).
2. Download `ZAP_2.17.0_Crossplatform.zip` from
   <https://github.com/zaproxy/zaproxy/releases/tag/v2.17.0> and extract it to
   `%LOCALAPPDATA%\tools\ZAP_2.17.0` (the ZIP contains a top-level `ZAP_2.17.0` folder).
3. Start ZAP headless on loopback with the same key as `.env`:

```powershell
.\scripts\start-zap.ps1
```

The script sets `JAVA_HOME`, binds the API to `127.0.0.1`, uses `.runtime\zap` as session directory and
reads `ZAP_API_KEY` from `.env`. Manual equivalent:

```powershell
$env:JAVA_HOME = "$env:LOCALAPPDATA\tools\jdk-17"
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
& "$env:LOCALAPPDATA\tools\ZAP_2.17.0\zap.bat" `
    -daemon -host 127.0.0.1 -port 8080 `
    -config api.key=YOUR_KEY `
    -config api.addrs.addr.name=127.0.0.1 `
    -config api.addrs.addr.regex=false
```

On the first start the `plugin` directory is empty; ZAP downloads its add-ons from the marketplace
(51 add-ons, 62 passive scan rules on this machine). Allow a few minutes and keep the machine online.

4. Set in `.env`:

```ini
ZAP_BASE_URL=http://127.0.0.1:8080
ZAP_API_KEY=YOUR_KEY
LAB_NETWORK_MODE=native
```

5. Restart the backend and confirm `GET /api/health` reports ZAP as available.

Without ZAP, every scan mode except `checks_only` is refused with a clear message; the UI preselects
`checks_only` when ZAP is unavailable.

---

## 13. Using the web interface

The sidebar contains twelve sections, grouped for navigation:

| Page | What it does |
| --- | --- |
| **Overview dashboard** | Scan totals, severity mix, posture score, posture trend, newly detected/resolved findings, resources and monitoring coverage |
| **New scan** | Bundled-lab or authorised-website target picker, domain/port/path input, scope preview, mode picker, blocking authorisation dialog, ZAP availability gate, saved automatic-PDF preference |
| **Scan history** | All scans with status, duration and finding counts; filter by status |
| **Live scan monitor** | Polls the real backend every three seconds for active scan progress, stage and warnings; never invents activity |
| **Vulnerability management** | Cross-scan filters: severity, scan, category, source, human review, AI status, endpoint, free text |
| **Attack surface** | Per-scan discovered endpoints, forms, parameters, API/GraphQL candidates, sensitive/auth-required flags, test coverage and technology fingerprints with evidence |
| **AI security analyst** | Per-scan AI status, triage coverage and a queue action for pending findings |
| **AI remediation** | Finding picker, deterministic resolution roadmap, optional language/context/snippet inputs, generated proposal with root cause, fix, before/after code, testing and verification |
| **Continuous monitoring** | Create, pause, resume, revoke and delete schedules; run now; next/last run, last error and linked scans |
| **Reports** | Completed-scan report downloads, report contents, comparison with the previous run, new/resolved/persistent counts, posture delta and a single Share report menu |
| **Integrations** | Live availability of backend/database, Ollama, ZAP and the report engine, plus API links and bundled targets |
| **Settings & audit** | Read-only effective configuration from the server, runtime limits, AI/recon/monitoring settings and the append-only audit log |

The finding detail page has ten sections: scanner output, evidence, AI interpretation, impact, scanner
remediation, deterministic resolution roadmap, AI remediation proposal, references, limitations and human
review.

Typical flow:

1. Start Juice Shop (and ZAP for `passive`).
2. Create an authorised scan and watch progress on the scan detail or live monitor page.
3. Review the attack surface and discovered resources.
4. Review findings, open a finding, read the evidence.
5. Optionally run AI analysis on a single finding or up to 10 pending findings in bulk.
6. Optionally generate a human-reviewed AI remediation proposal.
7. Record a human review (`confirmed`, `false positive`, `accepted risk`) with notes.
8. Download the HTML or PDF report, share its summary by email or social link, and compare it with earlier runs.
9. Optionally create a recurring monitoring schedule.

Only one scan runs at a time. A second request returns `409 Conflict` with an explanatory message; this
protects the 7.7 GB host from two concurrent crawls. AI triage has its own single worker, so a completed scan
can be followed by another scan while the previous scan's advisory analysis is still finishing.

### UI gallery

Screenshots captured from the running production build on the verification machine:

| Screen | Screenshot |
| --- | --- |
| Overview dashboard | [`docs/screenshots/01-overview.png`](docs/screenshots/01-overview.png) |
| New authorised scan | [`docs/screenshots/02-new-scan.png`](docs/screenshots/02-new-scan.png) |
| Attack surface | [`docs/screenshots/03-attack-surface.png`](docs/screenshots/03-attack-surface.png) |
| Continuous monitoring | [`docs/screenshots/04-monitoring.png`](docs/screenshots/04-monitoring.png) |
| Reports | [`docs/screenshots/05-reports.png`](docs/screenshots/05-reports.png) |
| Scan history | [`docs/screenshots/06-scan-history.png`](docs/screenshots/06-scan-history.png) |
| Finding detail | [`docs/screenshots/07-finding-detail.png`](docs/screenshots/07-finding-detail.png) |
| Settings & audit | [`docs/screenshots/08-settings-audit.png`](docs/screenshots/08-settings-audit.png) |
| Integrations | [`docs/screenshots/09-integrations.png`](docs/screenshots/09-integrations.png) |
| Automatic PDF delivery | [`docs/screenshots/10-auto-download.png`](docs/screenshots/10-auto-download.png) |
| Deterministic resolution roadmap | [`docs/screenshots/11-resolution-roadmap.png`](docs/screenshots/11-resolution-roadmap.png) |
| Report sharing | [`docs/screenshots/12-share-report.png`](docs/screenshots/12-share-report.png) |

The dashboard screenshot shows the operator-created custom scans present in the local database, so its totals
are higher than the bundled-lab verification numbers quoted below. Screenshots are illustrative of the UI, not
additional scan evidence.

### Automatic PDF download

1. On **New scan**, the **Report delivery** panel has **Download the PDF report automatically when this scan
   completes** enabled by default. The choice is saved as a per-browser preference
   (`localStorage["sentinelai.autoPdf"]`), not as a server setting.
2. When a scan is created, its id is queued in this browser only
   (`localStorage["sentinelai.pendingPdf"]`). A global watcher mounted in the layout polls only those queued
   scans, never every scan in the database.
3. When a queued scan reaches `completed`, the watcher removes it from the queue first and then requests
   `/api/scans/{id}/report/pdf?download=true`. Removing before the request prevents a duplicate download on a
   second watcher tick or a page reload.
4. `failed` and `cancelled` scans are removed without downloading. A dismissible toast reports the outcome.
5. If the browser is closed before completion, nothing can download; use **Reports** afterwards. Scans created
   by a monitoring schedule have no browser session to download to. Browser download settings can also block
   automatic downloads, in which case the manual **PDF** link remains available.

Verification on the running stack: a real `checks_only` scan
`31c9cf1495414d60a7915ae24d59a70e` was started from the UI with the preference enabled. When it completed, the
backend logged exactly one `GET /api/scans/31c9cf14…/report/pdf?download=true → 200 OK`; the queue entry was
cleared and the toast appeared. The response was `application/pdf`, `Content-Disposition: attachment`, about
22.8 KB (22,781 bytes on re-check), starting with `%PDF-1.4`.

### Resolution roadmap and hints

Every finding has **6. Resolution roadmap & hints** on the finding detail page and **Resolution roadmap &
hints** on the AI remediation page. The roadmap is built by the backend from the scanner rule or category, not
from the response evidence, so it is available even when Ollama is stopped.

- All 14 `PY-*` rules have a rule-specific guide.
- ZAP alerts map to a category guide for security headers, CSRF, transport security, information disclosure,
  cross-site scripting, SQL injection, path traversal, OS command execution, vulnerable JavaScript libraries
  and `Other`; an unknown category gets a general guide.
- Each guide contains three quick hints, four phases (prepare, fix, verify, prevent), acceptance criteria,
  verification steps, common pitfalls, HTTPS-only references and a **Copy checklist** action.
- The response includes a `notice` stating that the roadmap does not add evidence or prove exploitability.
- `GET /api/findings/{id}/resolution` returns the same guide for API clients. It is generated on demand and is
  not stored, so it cannot drift from the current rule metadata.

The roadmap complements, rather than replaces, the AI remediation proposal: the roadmap is deterministic and
reproducible; the AI proposal is optional, slower and explicitly advisory.

### Fast scans and background AI

The default profile is tuned to finish well inside one minute on the bundled lab:

| Setting | Default | Effect |
| --- | --- | --- |
| `SCAN_MAX_DURATION_SECONDS` | `55` | Wall-clock budget for checks, recon and ZAP |
| `ZAP_SPIDER_MAX_CHILDREN` | `5` | Smaller spider breadth |
| `ZAP_PASSIVE_WAIT_SECONDS` | `40` | Bounded passive-queue wait, also clipped by the scan budget |
| `RECON_MAX_PAGES` | `6` | Smaller attack-surface crawl |
| `AI_TRIAGE_ASYNC` | `true` | Triage runs after the scan completes |

The budget is passed into the Python checks, the crawler and the ZAP client. When it expires, each stage stops
and records a warning; the scan still stores what it collected and completes normally. The report and the scan
detail state that results are partial.

AI triage is no longer part of the scan's runtime. After the scan is marked `completed`, its id is submitted to a
separate single-worker executor. `ai_status` stays `pending` until the model finishes, then becomes `completed`,
`partial`, `unavailable`, `failed` or `skipped`. The scan status, progress and duration remain those of the
scanner. The AI analyst page can still queue more findings manually, and setting `AI_TRIAGE_ASYNC=false` restores
the old blocking behaviour.

Measured on the Docker stack with 23 passive findings and the real local model:

| Mode | Scan runtime | Findings | AI |
| --- | --- | --- | --- |
| `passive` | **13.8 s** | 23 | completed in the background afterwards; scan status/duration unchanged |
| `checks_only` | **1.2 s** | 5 | completed in the background afterwards; scan status/duration unchanged |

Because the scan completes first, an automatic PDF download can happen before the background AI analysis is
stored. The report then shows `pending` or `unavailable` for AI and remains honest; download it again later for
the completed AI narrative.

### Report sharing

**Reports** and every completed **scan detail** page show one **Share report** button. The button opens a menu
that contains every option:

- **Email** opens the default mail app, **Gmail** opens Gmail's compose window, and **WhatsApp**,
  **Telegram**, **Facebook**, **LinkedIn** and **X** open their share dialogs.
- The prepared message contains the target label, scan id, mode, timestamp, severity counts, a report link and
  the passive-scan disclaimer. It never contains evidence, headers, cookies or finding text.
- **Copy summary** copies the same text. **Share file…** appears when the browser supports the Web Share API
  and prefers attaching the generated PDF; on unsupported desktop browsers it is hidden.
- **Download PDF** downloads the full report for manual attachment. It fetches the PDF as a blob and saves it
  through a temporary download link, so it still works when a browser would otherwise open the PDF inline. If
  fetching is blocked, it falls back to the direct report endpoint, and the page reports success or the actual
  error instead of failing silently. The **PDF** button on the scan detail header and the **Download PDF**
  button on **Reports** use the same path.
- Nothing is sent by the backend or automatically by the page. The operator chooses the recipient and completes
  the send in the external app.

The share link is absolute for the current origin, so it only resolves for someone who can reach this
SENTINELAI host. For an external recipient, download the PDF and attach it instead of sending the link. Social
networks may cache a public link, so do not post a report containing sensitive infrastructure details.

---

## 14. Scan modes

### `passive` (default when ZAP is available)

1. Scope-validate the target and resolve its addresses.
2. Ask ZAP to spider the site within `SCAN_MAX_REQUESTS`, `SCAN_CRAWL_DEPTH` and
   `ZAP_SPIDER_MAX_CHILDREN`.
3. Wait for the passive scan queue, bounded by `ZAP_PASSIVE_WAIT_SECONDS` and the shared 55-second scan budget.
4. Collect alerts, normalise them, and filter anything outside the approved scope.
5. Run the deterministic Python checks in parallel.
6. Run bounded same-scope reconnaissance and persist discovered resources and fingerprints.
7. De-duplicate, redact secrets, store findings/resources and mark the scan `completed`.
8. Run optional AI triage in a background worker and update `ai_status` when it finishes.
9. Append audit events for creation, completion, failure or cancellation.

### `checks_only` (works without ZAP)

Runs only the Python checks and reconnaissance. Useful for a first demonstration, CI smoke tests, or machines
where ZAP is not installed. It assesses the configured safe paths on the approved host and maps same-scope
resources up to the recon caps.

Both modes are non-destructive. There is intentionally no "active", "attack" or "full" mode.

### Depth: `standard` or `deep`

Depth is independent of the mode and is selected on the New scan page. Both depths share the same 55-second
wall-clock budget; the deep profile simply spends it on more coverage:

| | `standard` | `deep` |
| --- | --- | --- |
| Crawl pages | `RECON_MAX_PAGES` (6) | `DEEP_RECON_MAX_PAGES` (25) |
| Resource cap | 300 | 800 |
| Request cap | `SCAN_MAX_REQUESTS` (150) | `DEEP_SCAN_MAX_REQUESTS` (300) |
| Concurrency | 2 | 4 |
| JavaScript bundles | not fetched | up to `DEEP_JS_ASSETS` (10) fetched and parsed for paths |
| Curated endpoint list | — | up to `DEEP_DISCOVERY_PATHS` (14) conventional paths |
| Parameter inventory | forms and links | forms, links and every URL query string |
| CORS probe | — | one GET with a synthetic `Origin` header |

The curated list is a short, fixed set of conventional entry points (`/api`, `/graphql`, `/health`,
`/.well-known/security.txt`, …). It is **not** a brute-force wordlist: there is no credential use, no payload,
no fuzzing and no request flood, and every URL still passes the scope guard. If the budget runs out, the scan
completes with partial results and a warning, exactly like a standard scan.

---

## 15. Deterministic checks reference

| Rule | Severity | What it observes |
| --- | --- | --- |
| `PY-HDR-001` | Medium | No Content-Security-Policy header or meta policy |
| `PY-HDR-002` | Medium | Missing HSTS on HTTPS (or `max-age=0`) |
| `PY-HDR-003` | Low | Missing `X-Content-Type-Options: nosniff` |
| `PY-HDR-004` | Low | Missing `Referrer-Policy` |
| `PY-HDR-005` | Medium | No `X-Frame-Options` and no CSP `frame-ancestors` |
| `PY-CKI-001` | Medium | Cookie without `HttpOnly` |
| `PY-CKI-002` | Medium/Low | Cookie without `Secure` (Medium on HTTPS, Low on HTTP) |
| `PY-CKI-003` | Low/Medium | Cookie without `SameSite`, or `SameSite=None` without `Secure` |
| `PY-TRN-001` | Informational | Origin served over plaintext HTTP (one row per scan) |
| `PY-INF-001` | Low | `Server` banner contains a version number |
| `PY-INF-002` | Low | Framework fingerprint headers (`X-Powered-By`, …) |
| `PY-CAC-001` | Low | Sensitive/API response without an explicit cache policy |
| `PY-COR-001` | Medium/Info | Reflected/wildcard `Access-Control-Allow-Origin` (deep profile only) |
| `PY-ERR-001` | Medium | 5xx response to a benign `GET` |
| `PY-ERR-002` | Medium | Stack-trace or debug markers in the body |

Every rule records the exact request, status code, relevant headers and a redacted excerpt. Header rules
apply to HTML responses; JSON endpoints are not penalised for missing browser-only headers.

### 15.1 Attack Surface Intelligence

`run_recon()` performs a bounded breadth-first crawl from the authorised seed URL. It records:

- HTML links, scripts, forms and their declared parameters;
- `robots.txt` and sitemap entries, only when the response really is that format;
- OpenAPI/Swagger documents and declared paths, only when the body parses as JSON and contains
  `paths`, `openapi` or `swagger`;
- GraphQL and REST candidates extracted from inline JavaScript and asset paths;
- technology fingerprints (web server, framework, language, CMS, JavaScript/CSS library, API type) with a
  confidence score and short evidence string;
- every query-string parameter name, alongside the form parameters, so the inventory covers GET as well as POST.

In the **deep** profile it additionally:

- fetches up to `DEEP_JS_ASSETS` same-origin JavaScript bundles and extracts API paths from them;
- probes the curated `DISCOVERY_PATHS` list relative to the authorised base path, bounded by
  `DEEP_DISCOVERY_PATHS`;
- sends one GET with `Origin: https://sentinelai.invalid` and records `PY-COR-001` when the response reflects
  that origin or allows `*` (with credentials escalates the severity).

Every candidate is validated by the same scope guard before it is fetched or stored. A single-page application
that returns `index.html` for every path is not recorded as an API or discovery file. Caps
(`RECON_MAX_PAGES`, `RECON_MAX_RESOURCES`, `DEEP_RECON_MAX_PAGES`, `DEEP_RECON_MAX_RESOURCES`) and warnings
prevent unbounded crawling. Reconnaissance never submits a form, sends credentials, uses a brute-force wordlist
or follows redirects.

### 15.2 Continuous monitoring

`MonitoredTarget` rows store the label, target, mode, frequency, authorisation attestation and lifecycle
status. The background scheduler polls the database, starts due scans through the normal scan service, and
records `last_scan_id`, `last_run_at`, `next_run_at` and `last_error`. Controls:

- create a schedule only with `authorization_confirmed=true`;
- pause, resume, revoke (permanent) or delete;
- run now without waiting for the next due time;
- every run is a normal scan, so findings, resources, reports and comparisons remain available;
- the comparison endpoint classifies findings using `source|rule_id|endpoint|parameter`, not the evidence
  hash, so an evidence change does not look like a new vulnerability.

---

## 16. AI triage with Ollama

The AI layer is **optional**. The scanner is fully functional without it.

### Install and pull a model

1. Install Ollama for Windows from <https://ollama.com/download/windows>.
2. Pull the configured model (about 1 GB download for the 1.5B instruct tag):

```powershell
ollama pull qwen2.5:1.5b-instruct
ollama list
```

3. Confirm the API answers:

```powershell
Invoke-RestMethod http://127.0.0.1:11434/api/tags
```

4. For a native backend, keep `OLLAMA_BASE_URL=http://127.0.0.1:11434`. Compose ignores that value on
   purpose: inside the backend container `127.0.0.1` is the container itself, so it uses
   `OLLAMA_DOCKER_BASE_URL` (default `http://host.docker.internal:11434`).

### What the model receives

- The finding's rule, category, endpoint, severity, CWE and a **redacted, length-capped** evidence excerpt.
- Up to `AI_MAX_RETRIEVED_DOCS` curated guidance documents, fenced as data.
- A system prompt that forbids inventing evidence and requires structured JSON.

### What the model returns

Summary, observed facts, assessment, evidence-support rating, a **separate** severity recommendation,
remediation steps, safe verification steps, limitations and allow-listed references.

### Guardrails

- Input is capped at `AI_MAX_INPUT_CHARS`; evidence is redacted first.
- Retrieved documents are scanned for prompt-injection patterns before inclusion.
- Output is parsed and validated; malformed output becomes `failed`, not a silent pass.
- Reference URLs must match an allow-list of domains (OWASP, MITRE, NIST, PortSwigger, MDN, ZAP).
- AI status is stored per finding (`pending`, `completed`, `partial`, `failed`, `unavailable`, `disabled`,
  `skipped`) and per scan.
- Only six findings per scan are triaged automatically; the UI can queue ten more at a time.
- With `AI_TRIAGE_ASYNC=true` (default) the scan completes before triage starts, so a slow model never changes
  the scan's status or duration. Triage uses its own single worker and updates `ai_status` afterwards.
- **The AI can never mark a finding confirmed.** Only `PATCH /api/findings/{id}/review` does that.

### AI remediation assistant

`POST /api/findings/{id}/remediation` accepts an optional `language`, deployment `context` and source
`code_snippet` and returns validated JSON: explanation, root cause, risk, step-by-step remediation, secure
coding guidance, illustrative before/after code, testing recommendations, verification steps, limitations and
allow-listed references.

- The output is labelled **advisory** and **requires human review**.
- The assistant cannot patch a website and never claims a fix was applied.
- The submitted snippet is sent to the model for that request only. It is **not** persisted in the database,
  reports, audit log or application logs. This was verified by generating advice with a unique marker and
  searching every SQLite text column.
- Only the generated advice is stored (`remediation_advice`), together with model, prompt version and status.
- When the model is unavailable, the endpoint returns a failed/unavailable proposal and the finding remains
  unchanged.

### Verified behaviour without Ollama

With no Ollama service running, a live API call returned `status = "unavailable"` with the message
“Ollama is not reachable … Conventional scanner findings remain available.” The finding, its scanner
severity and the report were unaffected.

### Verified behaviour with a real local model

Ollama 0.40.13 with `qwen2.5:1.5b-instruct` (986 MB) was installed and used for a real passive scan:
six findings were triaged, each call returned schema-valid JSON, and the AI severity recommendation was
stored separately from the scanner severity. The retrieved OWASP/ZAP context appeared in
`retrieved_context`, and the allow-listed reference check passed. Median latency was ~49 seconds per
finding on this CPU-only laptop (no GPU), so a scan with the maximum of six triaged findings spends about
five minutes in the AI stage. Findings beyond the cap stay `pending` and the report is generated without
waiting for them.

The model can still be wrong: in the sample it rated a missing CSP header “Medium” (matching ZAP) but
added speculative verification advice. That is why `evidence_support` and `limitations` are shown next to
every analysis and why the scanner severity is never overwritten.

---

## 17. The three-layer finding model

```text
┌──────────────────────────────────────────────────────────────┐
│ 1. Scanner detected                                          │
│    source, rule id, severity, confidence, endpoint, evidence │
│    Immutable. Redacted only.                                 │
├──────────────────────────────────────────────────────────────┤
│ 2. AI assessed                                               │
│    summary, facts, assessment, recommended severity          │
│    Advisory. Stored in ai_analyses. Never overwrites layer 1.│
├──────────────────────────────────────────────────────────────┤
│ 3. Human verified                                            │
│    unreviewed | confirmed | false_positive | accepted_risk   │
│    Notes and reviewed_at. The only confirmation mechanism.   │
└──────────────────────────────────────────────────────────────┘
```

The UI shows all three badges on every row and explains the distinction on the finding detail page. The
reports repeat the same warning.

---

## 18. Reports

- HTML: `GET /api/scans/{id}/report/html` (inline) and `?download=true` (attachment).
- PDF: `GET /api/scans/{id}/report/pdf` (`attachment` by default, `?download=false` for inline).
- The New scan page can download the PDF automatically when the scan completes (see section 13).
- The Reports page and completed scan detail pages expose one **Share report** menu containing Email, Gmail,
  WhatsApp, Telegram, Facebook, LinkedIn, X, the native share sheet, a copied summary and a PDF download.
  Sharing is client-side; the backend has no send or publish endpoint. PDF downloads fetch the file as a blob
  with a direct-endpoint fallback and show success or error feedback. See section 13 for the privacy caveats.
- Archived copies are written to `reports/scan-<short-id>-report.{html,pdf}`.
- If the reports directory is read-only, the download still succeeds and only the archive step logs a
  warning.

The report contains:

1. Scan identification (id, mode, target, timestamps, duration, AI status).
2. Scope, authorisation and methodology.
3. Executive summary with severity counts, posture score and human-review counts.
4. Attack-surface summary: total endpoints/resources, forms, parameters, API endpoints, auth-required,
   sensitive, tested and untested counts.
5. Technology fingerprints with category, confidence and evidence.
6. Detailed findings: scanner facts, evidence, CVSS where justified, CWE/WASC, OWASP mapping, AI interpretation,
   human review, scanner remediation and AI remediation advice (clearly labelled as requiring review).
7. References and limitations, including:

> A scan that returns no alerts is not a “passed” security test. Passive checks only observe what they were
> configured to observe in the traffic that was crawled.

Report content is generated from stored records only; nothing is invented at render time. AI advice is included
only when it was stored for that finding; it never replaces the scanner's own severity or remediation text.

---

## 19. REST API reference

Interactive docs: <http://127.0.0.1:8000/docs> (OpenAPI JSON at `/openapi.json`).

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Database, AI and ZAP availability |
| `GET` | `/api/config` | Targets, modes, limits, AI/ZAP status |
| `GET` | `/api/dashboard` | Aggregated dashboard payload with posture/history/resources/monitoring |
| `POST` | `/api/scans` | Create a scan `{target_id, mode}` or `{target_id: "custom", target_url, authorization_confirmed: true, mode}` → `201`, `400` if unauthorised/out of scope, or `409` if busy |
| `GET` | `/api/scans` | List scans (`limit`, `offset`, `status`) |
| `GET` | `/api/scans/{id}` | Scan detail and progress |
| `POST` | `/api/scans/{id}/cancel` | Request cancellation |
| `GET` | `/api/scans/{id}/findings` | Findings with filters and sorting |
| `POST` | `/api/scans/{id}/analyze` | Queue bulk AI analysis (bounded) |
| `GET` | `/api/scans/{id}/resources` | Discovered resources, attack-surface summary and technologies |
| `GET` | `/api/scans/{id}/compare` | New/resolved/persistent findings versus the previous completed scan |
| `GET` | `/api/scans/{id}/report/html` | HTML report |
| `GET` | `/api/scans/{id}/report/pdf` | PDF report |
| `GET` | `/api/findings` | Cross-scan findings with filters |
| `GET` | `/api/findings/filters` | Filter values and scan options |
| `GET` | `/api/findings/{id}` | Finding detail, evidence, AI analysis and stored remediation advice |
| `GET` | `/api/findings/{id}/analysis` | Latest AI analysis |
| `POST` | `/api/findings/{id}/analysis` | Analyse one finding |
| `GET` | `/api/findings/{id}/remediation` | Latest stored remediation proposal (404 when none) |
| `POST` | `/api/findings/{id}/remediation` | Generate a remediation proposal (optional snippet/context) |
| `GET` | `/api/findings/{id}/resolution` | Deterministic rule/category resolution roadmap (no AI, no evidence) |
| `PATCH` | `/api/findings/{id}/review` | Record a human decision |
| `GET` | `/api/monitoring` | List schedules |
| `POST` | `/api/monitoring` | Create a schedule (requires authorisation confirmation) |
| `POST` | `/api/monitoring/{id}/run` | Run a schedule now |
| `POST` | `/api/monitoring/{id}/pause` / `resume` | Pause or resume a schedule |
| `POST` | `/api/monitoring/{id}/revoke` | Permanently revoke a schedule |
| `DELETE` | `/api/monitoring/{id}` | Delete a schedule |
| `GET` | `/api/monitoring/{id}/history` | Scans produced by a schedule |
| `GET` | `/api/audit` | Audit log (`limit`, `offset`, `event`) |
| `GET` | `/api/settings` | Read-only effective configuration (no secrets) |

Example:

```powershell
$body = @{ target_id = "juice-shop"; mode = "checks_only" } | ConvertTo-Json
$scan = Invoke-RestMethod -Method Post http://127.0.0.1:8000/api/scans `
    -ContentType "application/json" -Body $body
Invoke-RestMethod "http://127.0.0.1:8000/api/scans/$($scan.id)"
```

Errors use FastAPI's `{"detail": "..."}` shape. `400` = scope violation or missing authorisation, `404` =
unknown id, `409` = scan already running / already finished, `422` = validation error.

For an authorised website:

```powershell
$body = @{
  target_id = "custom"
  target_url = "https://example.com"
  authorization_confirmed = $true
  authorization_notes = "Permission reference"
  mode = "checks_only"
} | ConvertTo-Json
Invoke-RestMethod -Method Post http://127.0.0.1:8000/api/scans `
    -ContentType "application/json" -Body $body
```

---

## 20. Security controls and threat model

**Primary threat:** a user or a compromised UI tries to make the scanner attack a third party, reach cloud
metadata, port-scan the host, follow a redirect off-scope, or turn the LLM into an instruction channel.

| Control | Implementation |
| --- | --- |
| Bundled target allow-list | Exact `target_id` lookup in `config/approved_targets.json` |
| Custom target authorisation | API requires `authorization_confirmed=true`; UI shows a blocking warning dialog; attestation stored and reported |
| Origin pinning | Custom input normalised to one scheme, host, port and path prefix; queries, fragments, credentials, traversal and out-of-scope paths rejected |
| Host/port/path pinning | Exact host, port and boundary-aware path-prefix checks in `scope_guard.py`; ZAP alerts filtered by host, port and path |
| DNS rebinding / metadata | Scheme allow-list, host rules, `assert_allowed_addresses` on create and before every custom request, metadata addresses always blocked |
| Private-range abuse | Private, loopback and link-local targets rejected unless `ALLOW_PRIVATE_TARGETS=true`; bundled targets limited to explicit lab hosts |
| Redirect escape | `allow_redirects=False` in Python checks; ZAP spider uses `subtreeOnly`; alerts outside the target host/port/path are dropped |
| Resource exhaustion | Request, depth, duration, size, recon-page/resource and concurrency caps; single scan at a time |
| Recon scope | Every discovered URL is re-validated by the scope guard before fetch/storage; no subdomain expansion; SPA fallbacks rejected |
| Monitoring authorisation | Creating a schedule requires `authorization_confirmed=true`; pause/resume/revoke is available; every run revalidates scope |
| AI remediation secrecy | Submitted snippets are used for one request and never persisted; only generated advice is stored |
| Auditability | Append-only `audit_logs` for scan lifecycle, monitoring actions and remediation generation; secrets redacted |
| SSRF via ZAP | Fixed Compose subnet, ZAP pinned IP, API allow-list limited to `localhost`/`127.0.0.1` and `zap`/`172.28.0.*`, no published ZAP port |
| Secret leakage | Header/cookie/URL redaction before storage and before any AI prompt |
| Prompt injection | Untrusted evidence fenced, injection patterns detected, references allow-listed |
| AI over-trust | Separate fields, advisory labels, no path from AI output to `confirmed` |
| Web hardening | nginx CSP `script-src 'self'`, `X-Frame-Options: DENY`, `nosniff`, no inline scripts |
| Container hardening | Backend runs as uid 10001; healthchecks; loopback-only publishing |

Out of scope: multi-tenant isolation, user accounts/RBAC, authenticated scanning, TLS termination, active ZAP
attack scanning and internet-facing deployment. This is a single-user teaching lab.

---

## 21. Testing and verification

### Run the suites

```powershell
.\scripts\run-tests.ps1                 # backend only
.\scripts\run-tests.ps1 -Frontend       # backend + type-check + build
```

Manual equivalents:

```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest

cd ..\frontend
npm.cmd run build
```

### Result on this machine

```text
173 passed, 1 warning in 42.00s
tsc --noEmit: clean
vite build: 675 modules transformed, built in 3.24 s (791.39 kB JS / 215.53 kB gzip)
```

The only warning is a Starlette test-client deprecation notice about `httpx`; it does not affect
application behaviour. The Vite build emits only its standard chunk-size advisory; the bundle is not a
deployment blocker for a local lab.

### Verification matrix (what was actually executed)

Full evidence, including the real scan ids and timings, is in
[`docs/DELIVERY_REPORT.md`](docs/DELIVERY_REPORT.md).

| Area | Method | Result |
| --- | --- | --- |
| Backend unit + integration tests | `pytest` | **PASS** - 522 tests |
| Frontend type-check | `tsc --noEmit` | **PASS** |
| Frontend production build | `vite build` | **PASS** - 675 modules |
| API startup | uvicorn on `127.0.0.1:8000` | **PASS** |
| `/api/health`, `/api/config`, `/api/dashboard`, `/api/settings`, `/api/audit` | live HTTP | **PASS** |
| `checks_only` scan end-to-end | live scan against a local static HTTP origin | **PASS** — 16 findings, deduplicated |
| HTML report | live download | **PASS** — 34 KB, disclaimers present, no double CWE labels |
| PDF report | live download | **PASS** — `%PDF-` magic, 17 KB |
| Resolution roadmap | live `GET /api/findings/{id}/resolution` + UI | **PASS** — rule-specific (PY), category (ZAP) and generic fallbacks; 4 phases, 3 hints; no evidence echoed |
| Automatic PDF download | real UI `checks_only` scan with preference enabled | **PASS** — exactly one `report/pdf?download=true` request, HTTP 200, queue cleared, toast shown |
| Human review | live `PATCH` | **PASS** — status saved, scanner severity unchanged |
| AI unavailable degradation | live `POST /analysis` with no Ollama | **PASS** — `unavailable`, finding intact |
| UI pages | headless Chromium against `vite preview` | **PASS** — 6 pages, zero console errors |
| Juice Shop 20.3.0 | official `win32_x64` release, `node build/app.js` | **PASS** — HTTP 200, title “OWASP Juice Shop” |
| ZAP 2.17.0 daemon | Crossplatform ZIP, Temurin 17, API on `127.0.0.1:8080` | **PASS** — 62 passive rules, 51 add-ons |
| `passive` scan end-to-end | real ZAP + real Juice Shop, `POST /api/scans` | **PASS** — 23 findings (17 medium, 3 low, 3 info), 300 s (pre-speed-profile run) |
| Fast `passive` scan | Docker stack, real ZAP + Juice Shop, stopwatch | **PASS** - **13.8 s**, 23 findings, AI completed in background, stage reset to `Completed` |
| Fast `checks_only` scan | Docker stack, stopwatch | **PASS** — **1.2 s**, 5 findings |
| Background AI triage | live scan + Ollama | **PASS** — scan completed with `ai_status=pending`, analyses filled in afterwards |
| Report sharing | production UI, DOM inspection | **PASS** - one Share report menu with 7 provider links, copy, native share and PDF; blob PDF download completed; zero console errors; summary contains no evidence |
| Tab icon | browser load + nginx access log | **PASS** — `favicon.ico`, `favicon.svg`, `favicon-32.png`, `apple-touch-icon.png` and `site.webmanifest` all `200` with correct types; browser requested them; zero console errors |
| Deep discovery profile | live `checks_only` + `depth=deep` against Juice Shop | **PASS** — scan `6317dd53…`, **2.2 s**, 5 findings plus `PY-COR-001`; 31 resources / 28 endpoints (16 API) including paths extracted from `main.js`, `polyfills.js` and `scripts.js`; curated probes all inside scope |
| Deep profile caps | unit tests | **PASS** — page/resource/request/concurrency limits switch per depth; discovery cap and deadline honoured; standard depth sends no CORS probe |
| Post-restart re-verification | Docker Desktop restart, fresh `checks_only` scan | **PASS** — **2.2 s**, 5 findings, background AI `completed`, stage reset to `Completed`, PDF 22,850 B |
| Real Ollama triage | `qwen2.5:1.5b-instruct`, 6 findings | **PASS** — `completed`, ~49.5 s/finding on CPU |
| Reports on real scan | HTML + PDF download | **PASS** — 71 KB HTML, 38 KB PDF, `%PDF-` |
| Docker Desktop install | `winget install --id Docker.DockerDesktop` | **PASS** — 4.97.0, CLI/server 29.9.2, Compose v5.6.1 |
| WSL runtime + features | elevated `wsl --install --no-distribution`, then one reboot | **PASS** — WSL 3.0.3, default version 2, `vmcompute` running, `docker-desktop` distro |
| Docker engine | `docker info` | **PASS** — server 29.9.2, context `desktop-linux` |
| Compose stack | `docker compose up -d --build`, `docker compose ps` | **PASS** — four services, all `healthy` |
| Compose stop/start cycle | `stop-lab.ps1`, then `start-lab.ps1 -Mode docker -NoBuild` | **PASS** — four healthy again; scan `e2084…` and its 23 findings persisted |
| Containerised health | `GET http://127.0.0.1:8080/api/health` via nginx | **PASS** — `status=ok`, `zap=true`, `ai=true`, `db=true` |
| Containerised `passive` scan | real ZAP + Juice Shop inside `sentinelai-labnet` | **PASS** — scan `e2084a2e26f24b5e968a63a48e515c96`, `completed`, 208 s, 23 findings (17 medium, 3 low, 3 info) |
| Containerised AI triage | `qwen2.5:1.5b-instruct` via `host.docker.internal` | **PASS** — `completed`, 6/6 capped findings |
| Containerised reports | HTML + PDF via nginx proxy | **PASS** — 70,427 B HTML, 38,117 B PDF, `%PDF-` |
| Real custom-target scan (own lab) | `POST /api/scans` custom `http://juice-shop:3000/rest`, temporary `ALLOW_PRIVATE_TARGETS=true` | **PASS** — scan `854f09f9…`, `completed`, 5 findings confined to `/rest`, AI 5/5, HTML 35,985 B, PDF 24,174 B |
| Containerised human review | live `PATCH /api/findings/{id}/review` | **PASS** — `confirmed`, scanner severity unchanged, `reviewed_at` set |
| SENTINELAI passive scan | scan `36a1f2def233484092bfa6fa7391a904` | **PASS** — completed, 23 findings, AI completed, recon warning exposed the `max_pages` bug (fixed) |
| SENTINELAI checks-only scan | scan `43a7c99e364140c08095d01d40712cb5` | **PASS** — completed, 5 findings, AI completed, **no recon warning** |
| Attack-surface API | `GET /api/scans/43a7…/resources` | **PASS** — 11 resources, 8 endpoints, 4 API candidates, 2 pages, 2 files, 3 scripts; tested/untested counts populated |
| Comparison API | `GET /api/scans/43a7…/compare` | **PASS** — previous scan `36a1…`, 0 new, 18 resolved, 5 persistent, posture delta **+64.6** |
| HTML report sections | live download of both scans | **PASS** — scope/authorisation/methodology, executive summary, attack surface/technology, findings, OWASP, AI advice, limitations |
| PDF reports | live download of both scans | **PASS** — `%PDF-1.4`, 39,676 B and 23,698 B |
| AI remediation | `POST /api/findings/b4d9…/remediation` | **PASS** — `completed`, model `qwen2.5:1.5b-instruct`, prompt v1.0.0, stored advice available via GET |
| Snippet non-storage | unique marker in submitted snippet, then SQLite text-column scan | **PASS** — marker absent from API response, stored advice and database |
| Frontend 12-section navigation | production build + live UI inspection | **PASS** — all sections routed; API errors surfaced rather than replaced with mock data |

The earlier `checks_only` scan used `python -m http.server 3000` as a **stand-in origin** on the approved
host and port, not Juice Shop. The passive scan above used the real OWASP Juice Shop 20.3.0 release and a
real ZAP 2.17.0 daemon. The containerised run repeated it with Juice Shop and ZAP inside `sentinelai-labnet`
(scan `e2084a2e26f24b5e968a63a48e515c96`).

### Issues found and fixed during live verification

1. `PY-TRN-001` (plaintext HTTP) was emitted once per checked path instead of once per origin, producing
   duplicate rows. Fixed with a regression test.
2. CWE ids were stored as `CWE-693` by Python rules but `693` by ZAP, and the UI added another prefix,
   rendering `CWE-CWE-693`. Both are now normalised to a bare number.
3. The findings-explorer scan dropdown rendered UTC while the rest of the UI rendered local time. The API
   now returns ISO timestamps and the browser formats them.
4. `npm run preview` was pinned to port 5173; corrected to 4173.
5. Relative paths in `.env` (`KNOWLEDGE_BASE_FILE`, `DATA_DIR`, …) were resolved against the process
   working directory, so starting uvicorn from `backend/` failed with “Knowledge base not found”. They are
   now resolved against the project root; absolute values are unchanged.
6. The Juice Shop image is distroless, so the Compose `CMD-SHELL` healthcheck failed with
   `stat /bin/sh: no such file or directory`. It now calls `/nodejs/bin/node` directly.
7. ZAP applies `api.addrs` to both the `Host` header and the source address. The original
   `172.28.0.*` allow-list rejected the image's own `localhost` probe, while a loopback-only list rejected
   the backend. The final regex accepts `localhost`/`127.0.0.1` and `zap`/`172.28.0.*`, still with no host
   port.

---

## 22. Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `docker: command not found` | Docker Desktop absent, or PATH not refreshed | `.\scripts\start-docker.ps1` adds the default install directory, or use the native path |
| `open //./pipe/docker_engine: The system cannot find the file specified` | Engine stopped, or WSL2 not active yet | `.\scripts\start-docker.ps1`; if it persists, reboot (VM Platform activation) and check `wsl --status` |
| `WSL2 installation is incomplete` / “virtualization is not enabled” | Reboot pending after enabling features | Reboot, then `wsl --update` and `wsl --set-default-version 2` |
| Containers cannot reach Ollama | `OLLAMA_BASE_URL=127.0.0.1` leaked into the container | Use the Compose default (`OLLAMA_DOCKER_BASE_URL`), not the native URL |
| ZAP unavailable in `/api/health` | ZAP not running or key mismatch | Start ZAP with the same `ZAP_API_KEY`; check `ZAP_BASE_URL` |
| `409 Scan already running` | One-scan-at-a-time guard | Wait for the active scan or cancel it |
| `400 Target is outside the approved scope` | Edited allow-list or wrong mode | Restore `config/approved_targets.json`; use `native`/`docker` correctly |
| API intermittently returns 500 with `unable to open database file` after a container recreate | Docker Desktop/WSL bind mount briefly lost SQLite WAL/SHM support | `docker compose restart backend` (remounts `./data`); confirm with the verification requests below. If it recurs, run natively or move the DB to a named volume |
| AI always `unavailable` | Ollama not running | Start Ollama, `ollama list`, check `OLLAMA_BASE_URL` |
| AI `failed` with parse errors | Model too small or prompt drift | Try a larger model; keep temperature low |
| `npm.ps1 cannot be loaded` | Execution policy | Use `npm.cmd` or the helper scripts |
| Frontend shows “Failed to load” | API not running | Start the backend; check the Vite proxy target |
| PDF is blank/500 | ReportLab failure | Check backend logs; HTML report still works |
| PDF did not download automatically | Preference off, browser blocked the download, page was closed, or the scan failed/cancelled | Open **Reports** and download manually; check the **Report delivery** checkbox before the next scan |
| Scan ends with a "time budget" warning | The 55-second cap was reached on a large or slow target | Results are partial by design; raise `SCAN_MAX_DURATION_SECONDS`, `ZAP_PASSIVE_WAIT_SECONDS` and `RECON_MAX_PAGES` for a thorough run |
| Shared report link does not open for someone else | The app is bound to `127.0.0.1` or a private host | Download the PDF and attach it, or deploy SENTINELAI on a reachable host you control |
| Port 8000 in use | Another process | `Get-NetTCPConnection -LocalPort 8000` then stop it |
| Reports not archived | Read-only volume | Download still works; check `REPORTS_DIR` permissions |

Useful diagnostics:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/health | ConvertTo-Json -Depth 4
docker compose ps
docker compose logs --tail 100 backend
Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 3000,8000,8080
```

---

## 23. Limitations, ethics and licence

### Limitations

- Passive coverage only: no exploitation, no active ZAP scanning, no business-logic testing.
- **Authenticated scanning is not implemented.** The data model and UI anticipate login configuration, session
  cookies, bearer tokens and custom headers, but this release does not inject credentials or maintain an
  authenticated session. Protected pages are only assessed if the crawler reaches them unauthenticated.
- **User accounts and role-based access control are not implemented.** There is no login, tenant isolation or
  per-user permission model. Any client that can reach the backend can use it. Bind the deployment to
  `127.0.0.1` and do not expose it to an untrusted network.
- ZAP alert quality depends on the crawled surface; a small crawl can miss pages.
- Deterministic checks are heuristics, not proofs. A missing header is a missing defence, not an exploit.
- Scanner severities are triage labels, not calibrated risk scores.
- The 1.5B local model is small; its explanations can be incomplete or wrong. It is capped and labelled.
  AI remediation proposals are illustrative and must be reviewed, tested and adapted by a human.
- SQLite and a single scan worker are appropriate for one user, not for concurrent teams. Monitoring schedules
  are processed by the same single-scan worker; a due schedule can be delayed while another scan runs. AI triage
  has a separate single worker.
- **The 55-second budget trades coverage for speed.** A very large site or a slow link can hit the budget; the
  scan then completes with partial results and a warning. Raise `SCAN_MAX_DURATION_SECONDS`, the ZAP and recon
  caps if you prefer more coverage over the one-minute target.
- **AI triage is asynchronous.** A report downloaded immediately at scan completion can show AI as `pending`;
  download it again after the model finishes for the completed narrative. This never blocks or fails the scan.
- Attack-surface discovery is deliberately bounded. It does not enumerate subdomains, brute-force paths,
  bypass authentication, parse JavaScript bundles exhaustively or infer endpoints from client-side routing
  beyond the configured caps. It also does not follow redirects.
- Custom-target DNS is resolved at validation and again before each request, but a DNS answer can still change
  between resolution and the actual connection (DNS rebinding). Outbound traffic is not pinned to the validated
  IP. ZAP's spider may also follow a same-site redirect; any alert outside the target host is discarded, but the
  request itself is made by ZAP. Use custom targets only for sites you trust and control.
- Custom targets require outbound internet access from the backend and, in Docker mode, from the ZAP container.
- The Docker Compose topology has been executed and verified on this machine (Docker Desktop 4.97.0 on WSL 2).
  It still depends on Docker Desktop and its WSL distro being available; on a host without virtualisation the
  native launcher is the fallback.
- Report PDFs use ReportLab without a browser rendering engine; complex HTML/CSS layouts are simplified in PDF.
- Automatic PDF download is a browser-side convenience. The queue lives in `localStorage`, only scans started from
  that browser are queued, and the watcher must keep a SENTINELAI page open. Browser download settings can still
  block the file; the manual PDF link and the Reports page remain authoritative. Samples created by a monitoring
  schedule are never auto-downloaded because there is no browser session.
- The resolution roadmap is deliberately deterministic and rule/category based. It gives safe operational
  guidance but cannot know a site's framework, deployment topology or exploitability. It is not a substitute for
  the AI remediation proposal (which is optional and advisory) or for an authorised human retest.
- Report sharing opens external apps and websites; the backend has no mail or social API integration. Links are
  only useful to someone who can reach this SENTINELAI host, and social platforms may cache or publish them.
  Treat every share as a disclosure of the target name, scan id and severity counts; share only with authorised
  recipients.
- The audit log is append-only at the application level but not tamper-proof against someone with direct
  SQLite filesystem access. Database backup recommendations are documented in the delivery report.

### Ethics and legal

Use this tool **only** against the Juice Shop instance you run locally for this project, or against a website
you own or have explicit written permission to test. The authorisation dialog and API flag are attestations,
not legal permission: you remain responsible for the scan. Scanning without authorisation is unlawful in most
jurisdictions. Juice Shop is intentionally vulnerable: keep it bound to `127.0.0.1` and never expose it to
the internet.

### Attribution

- OWASP Juice Shop — <https://owasp.org/www-project-juice-shop/> (MIT).
- OWASP ZAP — <https://www.zaproxy.org/> (Apache 2.0).
- Security guidance in `knowledge_base/security_guidance.json` is summarised from OWASP Cheat Sheets, the
  OWASP WSTG, MITRE CWE and NIST publications, with source URLs recorded per entry.
- Ollama — <https://ollama.com/>; Qwen2.5 model — <https://qwenlm.github.io/>.

This project is submitted for academic assessment. It is not a commercial security product and must not be
presented as a security certification.

---

## Feedback & support

Built and maintained by **Sadaf Akhtar Ansari**.

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Sadaf%20Akhtar%20Ansari-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/sadaf-akhtar-ansari-5276522b1/)
[![Email](https://img.shields.io/badge/Email-akhtersadaf341%40gmail.com-EA4335?style=for-the-badge&logo=gmail&logoColor=white)](mailto:akhtersadaf341@gmail.com)
[![GitHub](https://img.shields.io/badge/GitHub-SadafAAnsari-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/SadafAAnsari)

I'd be happy to receive any feedback or code reviews that can help me improve. If this project was useful,
a ⭐ on [the repository](https://github.com/SadafAAnsari/LLM-web-scanning-Tool-) goes a long way.
