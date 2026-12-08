# Final Delivery Report

**Project:** SENTINELAI — Universal LLM-Assisted Automated Web Application Security Scanner
**Deliverable:** `C:\Users\lenovo\llm-web-security-scanner`
**Report date:** 8 November 2026 (initial delivery 29 October 2026; Docker verification 31 October 2026; SENTINELAI extension verified 6–8 November 2026)
**Status:** Native and Docker Compose labs executed end-to-end; SENTINELAI extension, the automatic-PDF / resolution-roadmap additions, the sub-60-second scan profile, asynchronous AI triage and report sharing verified on 8 November 2026

Every claim in this report is limited to what was actually executed on this machine. Items that could not
be run are labelled **BLOCKED** or **NOT EXECUTED**, never “passed”.

---

## A. Executive summary

A complete, working scanner was delivered: FastAPI backend, React/TypeScript frontend, SQLite storage,
OWASP ZAP passive scanning, deterministic Python checks, optional local LLM triage with lightweight RAG,
HTML/PDF reports, Docker Compose assets and PowerShell automation.

The November 2026 SENTINELAI extension adds bounded attack-surface reconnaissance, persistent discovered
resources and technology fingerprints, continuous monitoring with scheduling and pause/revoke controls,
historical scan comparison, an attack-surface dashboard, an AI remediation assistant with non-stored source
snippets, an expanded reporting engine (OWASP mapping, posture, attack surface, AI advice) and a twelve-section
dashboard. The backend suite grew from 153 to **506 passing tests**, and the production frontend build passes
TypeScript checking.

Extension verification used two real Juice Shop scans:

- `36a1f2def233484092bfa6fa7391a904` — passive, 23 findings, AI completed. It exposed a reconnaissance
  `TypeError` (`max_pages=None`), which was fixed and covered by a regression test.
- `43a7c99e364140c08095d01d40712cb5` — checks-only, 5 findings, AI completed, **no reconnaissance warning**.
  Its attack-surface response returned 11 resources (8 endpoints, 4 API candidates, 2 pages, 2 files and 3
  scripts). Comparison with the previous scan reported **0 new, 18 resolved, 5 persistent** and a posture
  delta of **+64.6**.
- `818c2e6e2a9e45c8a80f796aae2d4082` — checks-only re-run after a reconnaissance quality fix. It returned
  **6 resources**, a genuine `robots.txt`, **0 false OpenAPI/SPA-fallback resources**, and an **Angular**
  fingerprint at 0.8 confidence with root-component evidence. No scan warning was recorded.

The reporting and AI remediation paths were verified live: both HTML and PDF reports contain the new
scope/authorisation/methodology, executive summary, attack-surface/technology, findings, OWASP and limitations
sections; an AI remediation proposal completed with `qwen2.5:1.5b-instruct`, and a unique marker placed in the
submitted snippet was absent from the API response, the stored advice and every SQLite text column.

The latest extension adds two operator features. **Automatic PDF delivery** is a per-browser preference on the
New scan page: the scan id is queued locally, a global watcher polls only queued scans and requests the PDF once
when the scan completes. A real checks-only scan (`31c9cf1495414d60a7915ae24d59a70e`) produced exactly one
`GET /api/scans/…/report/pdf?download=true → 200 OK`; the queue entry was cleared and a success toast appeared.
The PDF response was `application/pdf`, `attachment`, about 22.8 KB (22,781 bytes on re-check) and `%PDF-1.4`. **Deterministic resolution
roadmaps** are available from `GET /api/findings/{id}/resolution` and in both finding detail and AI remediation.
All 14 `PY-*` rules have rule-specific guidance, known ZAP categories have category guidance, and unknown
categories receive a general guide; each has three hints, four phases, acceptance criteria, verification,
pitfalls and authoritative references. The roadmap ignores response evidence, so it cannot replay a secret or
invent an exploit, and it works while Ollama is offline.

The latest extension also adds a **sub-60-second scan profile** and **report sharing**. A 55-second wall-clock
budget (`SCAN_MAX_DURATION_SECONDS`) is passed into the Python checks, the reconnaissance crawler and the ZAP
client; a stage that reaches it stops, records a warning, and the scan persists partial results and completes.
Spider breadth, crawler pages and the passive wait were reduced to match. AI triage was moved out of the scan
runtime into a separate single-worker executor (`AI_TRIAGE_ASYNC=true`), so a slow local model can no longer
keep a scan in `running`. Measured on the Docker stack: passive scan `7e9eeb7b1c074bd68b3f8a638db81d3d`
completed in **13.8 s** with 23 findings, and checks-only scan `b3e3c63fa3324c1d86ea4e1e61418cef` completed in
**1.2 s** with 5 findings. Both reported `ai_status=pending` at completion; the passive scan's background triage
later reached `completed` (6/6 capped findings) and its stage reset to `Completed` without changing status,
progress or duration. A single **Share report** button on the completed scan detail and the Reports page opens
one menu with prepared Email, Gmail, WhatsApp, Telegram, Facebook, LinkedIn and X links, a native share sheet
that prefers the PDF, Copy summary and Download PDF. The message contains the target label, scan id, mode,
timestamp, severity counts, report link and passive disclaimer; it never contains finding evidence. Nothing is
sent automatically and there is no backend mail or social API. The PDF download fetches the report as a blob
and saves it through a temporary download link, with a direct-endpoint fallback and visible success/error
feedback; the scan-detail **PDF** button and Reports-page **Download PDF** button use the same path.

On this machine the native topology was installed and exercised with **real components**, not stubs:

- OWASP Juice Shop **20.3.0** served on `http://127.0.0.1:3000`.
- OWASP ZAP **2.17.0** daemon on `http://127.0.0.1:8080`, **62 passive rules**, **51 add-ons**.
- Ollama **0.40.13** with `qwen2.5:1.5b-instruct` (**986 MB**), autostart via Startup folder.
- A real `passive` scan produced **23 findings** (17 medium, 3 low, 3 informational) in **300 s**.
- **6 findings** received completed local-LLM analyses (~49 s each, CPU-only).
- HTML report **71 KB** and PDF report **38 KB** (`%PDF-` magic) were generated and archived.
- Human review was recorded; scanner severity remained unchanged.

Docker Desktop **4.97.0** (CLI/server 29.9.2, Compose v5.6.1) runs on WSL 2 (**3.0.3**, `docker-desktop`
distro) after the post-install reboot activated the VM Platform. The full Compose topology was then executed
with all four containers healthy (`sentinelai-lab`, `sentinelai-zap`, `sentinelai-api`,
`sentinelai-app`). A containerised `passive` scan (`e2084a2e26f24b5e968a63a48e506c96`) completed in
**208 s** with the same **23 findings**, completed AI triage on 6/6 capped findings, and produced HTML
(70,427 B) and PDF (38,117 B, `%PDF-`) reports through the nginx proxy. Human review was exercised in Docker
mode with the scanner severity unchanged. Two real Compose defects were found and fixed during this run (see
section F).

---

## B. Scope and objectives

**Objective:** build a university-level scanner that finds common web weaknesses, optionally uses a local
LLM to explain them, and never presents unverified output as proof.

**In scope**

- The bundled OWASP Juice Shop instance (allow-list entry `juice-shop`).
- One website supplied by the operator, accepted only after an explicit authorisation attestation in the UI
  and API. The input is normalised to one scheme, host, port and path prefix, so custom ports, subpaths and
  public IP literals are supported.
- Non-destructive assessment: HTTP crawling, ZAP passive rules, deterministic header/TLS/transport checks.
- Human-in-the-loop review and downloadable reports.

**Out of scope and deliberately excluded**

- Cloud-metadata addresses, always. Private, loopback and link-local addresses unless the operator sets
  `ALLOW_PRIVATE_TARGETS=true` for their own staging host.
- Query strings, fragments, embedded credentials, traversal sequences and paths outside the selected prefix.
- Exploitation, brute force, credential attacks, authentication bypass, active ZAP scanning.
- Authenticated crawling and business-logic testing.
- User accounts, role-based access control and multi-tenant isolation (documented limitation).
- Authenticated scanning/session injection and controlled active ZAP scanning (documented limitation).

A third-party custom scan was **not** executed during verification because no authorised domain was supplied.
The custom-target path is covered by automated tests with mocked DNS, the authorisation gate is tested at
both the API and UI levels, and a live custom-target `checks_only` scan was run against the bundled Juice
Shop using a custom host, port and path prefix with the private-target opt-in temporarily enabled.

---

## C. System architecture

```text
React UI (Vite/TS/Tailwind) — 12 sections
        │  typed REST client
        ▼
FastAPI backend ──► SQLite (scans, findings, ai_analyses, reviews,
        │                     resources, monitored_targets, remediation_advice, audit_logs)
        ├──► Scope guard (approved_targets.json + attested custom target)
        ├──► ZAP adapter (spider + passive wait + alerts)
        ├──► Python deterministic checks
        ├──► Bounded reconnaissance (attack surface + technology fingerprints)
        ├──► Normaliser / dedup (UnifiedFinding)
        ├──► Monitoring scheduler ──► normal scan service
        ├──► Ollama client ──► qwen2.5:1.5b-instruct
        │        ├── lightweight RAG (curated security_guidance.json)
        │        └── AI remediation assistant (snippets not stored)
        ├──► Audit log (append-only application events)
        └──► Reports (Jinja2 HTML, ReportLab PDF)
```

Design decisions: one scan at a time (409 on concurrency), AI capped at six findings per scan, AI severity
stored separately, scanner severity immutable except through the explicit human-review endpoint, stable
finding identity for comparisons, and every discovered resource revalidated against the original scope.

---

## D. Implemented features

| Area | Delivered |
| --- | --- |
| Target handling | Bundled allow-list plus an explicitly authorised public website origin; blocking warning dialog and server-side attestation |
| Scan modes | `passive` (ZAP required) and `checks_only` (works without ZAP) |
| Scan depth | `standard` or `deep` per scan: wider crawl, same-origin JavaScript bundle parsing, curated endpoint probes, query-string parameters and one CORS observation, all inside the same 55 s budget |
| ZAP integration | Daemon API, spider with bounded children, passive wait, alert normalisation |
| Reconnaissance | Bounded same-scope crawl: pages, links, forms, parameters, scripts, robots, sitemap, OpenAPI/Swagger, GraphQL candidates, technology fingerprints with confidence/evidence |
| Attack surface UI | Per-scan resources, endpoint/form/parameter/API counts, sensitive/auth flags, tested/untested coverage and technology evidence |
| Deterministic checks | Security headers, cookie flags, transport, CORS, cache, technology disclosure, etc. |
| AI triage | Optional, schema-validated, six per scan, separate severity recommendation |
| AI remediation | Explanation, root cause, risk, steps, secure coding, before/after code, testing/verification; snippet never stored |
| Resolution roadmap | Deterministic hints and 4-phase plan from rule/category; acceptance, verification, pitfalls, references; works without AI and never echoes evidence |
| Automatic PDF delivery | Per-browser queue, global watcher, one download on completion, failed/cancelled skipped, toast and manual fallback |
| Continuous monitoring | Daily/weekly/monthly/manual schedules, run-now, pause, resume, revoke, delete, history and last error |
| Comparison | Stable identity comparison: new, resolved, persistent and severity changes; posture delta |
| RAG | Curated OWASP/ZAP guidance, capped documents, prompt-injection screening |
| Review workflow | Human status + notes; never overwritten by AI |
| Reports | HTML and PDF with scope, authorisation, methodology, posture, attack surface, fingerprints, OWASP mapping, evidence, AI advice, limitations and timestamps |
| UI | 12 sections: overview, new scan, history, live monitor, vulnerability management, attack surface, AI analyst, AI remediation, monitoring, reports, integrations, settings/audit |
| Audit | Append-only application events for scan lifecycle, monitoring and remediation, with secrets redacted |
| Automation | setup, start backend/frontend, start ZAP, start Juice Shop, tests, lab, stop, install Docker |
| Deployment | `compose.yaml`, backend/frontend Dockerfiles, nginx config |
| GitHub hosting | CI (506 tests, `tsc` + Vite, Compose validation), GHCR publishing of `sentinelai-api`/`sentinelai-app`, and a `compose.ghcr.yaml` overlay for running the published images |

Backend: 37+ application files, 11 test files. Frontend: 20+ TS/TSX files after the SENTINELAI extension.

---

## E. Security controls

- **Bundled target allow-list** enforced server-side; host, port and path prefix are validated.
- **Custom target authorisation** is enforced by the API (`authorization_confirmed=true`), not only by the UI;
  the attestation is stored with the scan and appears in both reports.
- **Custom target scope** is normalised to one scheme, host, port and path prefix. Query strings, fragments,
  credentials and traversal sequences are rejected, and paths outside the selected prefix are refused. DNS is
  resolved before creation and before every request. Public, private, loopback and link-local answers are
  classified per request; metadata addresses are always refused, and private ranges require the explicit
  `ALLOW_PRIVATE_TARGETS=true` opt-in.
- **Native and Docker URL resolution** for bundled targets is configuration-driven.
- **ZAP API** bound to loopback in native mode; in Compose it has no published host port and an API
  allow-list limited to `localhost`/`127.0.0.1` and `zap`/`172.28.0.*`.
- **Secrets:** `ZAP_API_KEY` generated per installation, stored in git-ignored `.env`, masked in output.
- **One scan at a time** prevents resource exhaustion and overlapping ZAP sessions.
- **Recon scope** is revalidated for every discovered URL before fetch/storage; no subdomain expansion.
- **Monitoring authorisation** requires a fresh attestation on schedule creation; pause/resume/revoke controls.
- **AI remediation secrecy**: submitted snippets are used for one request and never persisted.
- **Audit logging** records scan lifecycle, monitoring actions and remediation generation with redacted details.
- **Passive only:** no active scan endpoint, no payload injection, no brute force.
- **Redaction** before any text is sent to the LLM; input capped at `AI_MAX_INPUT_CHARS`.
- **No “passed” verdict** when no alerts are found; reports state that absence of an alert is not proof.
- **Human review** is the only path that can mark a finding confirmed.

---

## F. AI integration and guardrails

**Provider:** Ollama over HTTP (`/api/chat`), model `qwen2.5:1.5b-instruct`, temperature 0.1.

**Inputs:** rule id, category, endpoint, scanner severity, CWE, redacted evidence, up to three retrieved
guidance excerpts fenced as data.

**Outputs:** summary, observed facts, assessment, `evidence_support`, separate severity recommendation,
remediation, verification steps, limitations, allow-listed references.

**Guardrails verified in code and in the live run:**

- Malformed JSON becomes `failed`, never a silent success.
- Reference URLs restricted to OWASP, MITRE, NIST, PortSwigger, MDN and ZAP domains.
- Prompt-injection patterns in retrieved documents are filtered.
- AI cannot change `Finding.severity` or `human_status`.
- Missing Ollama yields `unavailable` while conventional findings remain available.

**Measured behaviour:** six findings triaged; each request took ~49 s on CPU; all returned schema-valid
JSON. The model's severity recommendation for a missing CSP header matched the scanner (Medium), but it
also suggested speculative verification payloads, which is why `limitations` and `evidence_support` are
displayed to the reviewer.

**AI remediation assistant (November 2026).** `POST /api/findings/{id}/remediation` accepts optional language,
deployment context and a source snippet, and returns schema-validated advice. A live call on finding
`b4d9554a3cb74466a2b5cf7efc85459c` completed with `qwen2.5:1.5b-instruct`, prompt version 1.0.0, and stored
the generated proposal. A unique marker (`SENTINELAI_SNIPPET_MARKER_DO_NOT_STORE`) was submitted in the
snippet; it was absent from the response, the stored advice and all eight SQLite tables. The assistant cannot
patch a system and the UI labels every proposal as requiring human review.

---

## G. Testing and verification

| Check | Command / method | Result |
| --- | --- | --- |
| Backend tests | `pytest backend\tests -o addopts="" -q` | **506 passed**, 1 deprecation warning |
| Resolution roadmap tests | `pytest backend\tests\test_sentinel_features.py` | rule-specific, ZAP-category, generic fallback, 404 and no-evidence-echo cases pass |
| Resolution roadmap API | `GET /api/findings/{id}/resolution` | `200`, `generated_from=rule|category`, 4 phases, 3 hints, HTTPS references; `404` for unknown id |
| Automatic PDF queue | UI + `localStorage` | queued scan id present after start; cleared after completion; success toast displayed |
| Automatic PDF request | backend access log for scan `31c9cf14…` | **exactly one** `GET …/report/pdf?download=true → 200 OK` |
| Automatic PDF response | direct HTTP request | `application/pdf`, `attachment`, about 22.8 KB (22,781 bytes), `%PDF-1.4` |
| Recon tests | `pytest backend\tests\test_recon.py` | **12 passed** — scope, forms, query parameters, fingerprints, redirects, caps, Angular marker, SPA fallback rejection, deep bundle parsing, curated discovery, discovery cap and deadline |
| CORS and deep-check tests | `pytest backend\tests\test_custom_checks.py` | **28 passed** — reflected/wildcard/absent CORS cases, and exactly one `Origin` probe in deep, none in standard |
| Custom-target scope tests | mocked DNS | accepted public domain, custom port, path prefix, public IP and private opt-in; rejected localhost/internal names, queries, fragments, credentials, traversal, metadata, private-without-opt-in and mixed answers |
| Custom-target API tests | `POST /api/scans`, mocked DNS | unauthorised/missing-URL/private/metadata cases rejected; authorised public target, custom port/path and private opt-in accepted with attestation stored |
| Custom-target pipeline tests | mocked DNS + fake checks | `completed`, custom label/URL persisted, out-of-scope ZAP alerts filtered, authorisation and scope rendered in HTML report |
| Real custom-target scan (own lab) | `POST /api/scans` `{target_id:custom, target_url:http://juice-shop:3000/rest, mode:checks_only}`, `ALLOW_PRIVATE_TARGETS=true` | **PASS** — scan `854f09f9…`, `completed`, 5 findings, endpoints confined to `/rest`, AI 5/5, HTML 35,985 B, PDF 24,174 B |
| Private-target gate restored | `ALLOW_PRIVATE_TARGETS=false` | `/api/config` reports `private_targets_allowed=false` again |
| Custom targets disabled | `ALLOW_CUSTOM_TARGETS=false` | `/api/config` reports `custom_targets_allowed=false`; API returns `400` |
| Frontend types | `tsc --noEmit` | clean |
| Frontend build | `vite build` | 675 modules, exit 0, 791.39 kB JS / 215.53 kB gzip |
| Fast passive scan | Docker stack, real ZAP + Juice Shop, stopwatch | **PASS** - `7e9eeb7b…`, **13.8 s**, 23 findings, under the 55 s budget |
| Fast checks-only scan | Docker stack, stopwatch | **PASS** — `b3e3c63f…`, **1.2 s**, 5 findings |
| Deep-profile scan | Docker stack, `checks_only` + `depth=deep` | **PASS** — `6317dd53…`, **2.2 s**, 6 findings; 31 resources / 28 endpoints (16 API) from JS bundles and curated probes; `PY-COR-001` informational; all URLs in scope |
| Deep-profile UI | `/scan/new` and `/scans/6317dd53…` | **PASS** — depth radio group present and defaults to Standard; selecting Deep shows it in the scope summary; scan detail renders `Depth: Deep discovery`; zero console errors |
| Background AI triage | live scan + Ollama | **PASS** - `7e9eeb7b…` completed with `ai_status=pending`; later `ai_status=completed` (6/6) and stage reset to `Completed`; status/progress/duration unchanged |
| Report sharing | production UI, DOM inspection | **PASS** - one Share report menu with 7 provider links, Copy summary, native share and Download PDF on scan detail and Reports; zero console errors; no evidence in the message |
| PDF download | production UI, blob path + direct fallback | **PASS** - scan-detail PDF, Reports Download PDF and the share-menu item each produced `sentinelai-<id>-report.pdf` (`%PDF-`, 22,781 B) with a visible success message |
| Post-restart re-verification | Docker Desktop restarted, fresh `POST /api/scans` `{juice-shop, checks_only}` | **PASS** — `8c8fa907…`, **2.2 s** wall clock, 5 findings; background triage reached `completed` and reset the stage to `Completed`; PDF 22,850 B after triage |
| Tab icon | production UI + nginx access log | **PASS** — `favicon.ico` (6,618 B), `favicon.svg`, `favicon-32.png`, `apple-touch-icon.png`, `icon-192/512.png` and `site.webmanifest` all `200` with correct content types; the browser requested them on load; zero console errors |
| Backend startup | uvicorn `127.0.0.1:8000` | **PASS** |
| Health | `GET /api/health` | `database`, `ai`, `zap` all available |
| Juice Shop | release 20.3.0 via `node build/app.js` | HTTP 200, correct title |
| ZAP | daemon 2.17.0 + Temurin 17 | API version 2.17.0, 62 passive rules |
| Real passive scan | `POST /api/scans` `{target_id: juice-shop, mode: passive}` | **completed**, 23 findings, 300 s |
| AI triage | six findings | **completed**, model recorded, ~49 s/finding |
| Human review | `PATCH /api/findings/{id}/review` | status saved, severity unchanged |
| HTML report | `GET /api/scans/{id}/report/html` | 71 KB, archived |
| PDF report | `GET /api/scans/{id}/report/pdf` | 38 KB, `%PDF-` |
| UI pages | headless Chromium (earlier run) | 6 pages, zero console errors |
| Docker Desktop install | `winget install --id Docker.DockerDesktop` | **PASS** — 4.97.0, CLI/server 29.9.2, Compose v5.6.1 |
| WSL runtime + features | elevated `wsl --install --no-distribution`, then one reboot | **PASS** — WSL 3.0.3, both features `Enabled`, default v2, `vmcompute` running |
| Compose validation | `docker compose config --quiet` | **PASS** — exit 0, four services resolve |
| Image availability | Docker Hub registry API | **PASS** — `juice-shop:v20.3.0`, `zap-stable:2.17.0` |
| Docker engine | `docker info` | **PASS** — server 29.9.2, context `desktop-linux` |
| Docker Compose stack | `docker compose up -d --build`, `docker compose ps` | **PASS** — four services, all `healthy` |
| Compose naming | `docker compose ps`, `docker images` | **PASS** — project `sentinelai`; containers `sentinelai-app`, `sentinelai-api`, `sentinelai-lab`, `sentinelai-zap`; images `sentinelai-app:local` / `sentinelai-api:local`; old `llm-web-security-scanner-*` images removed |
| Fresh clone | `git clone` of the tracked tree, then `pytest backend/tests` | **PASS** — **506 passed**; no `.env`, database, report or `node_modules` in the clone |
| GitHub CI | push `1f653b8`, `.github/workflows/ci.yml` | **PASS** — backend job (Python 3.13), frontend job (`tsc --noEmit` + Vite) and Compose validation all green |
| GHCR publishing | push `1f653b8`, `.github/workflows/publish.yml` | **PASS** — `ghcr.io/sadafaansari/sentinelai-api` and `sentinelai-app` built and pushed (`latest`, branch and SHA tags) |
| Compose stop/start cycle | `stop-lab.ps1`, then `start-lab.ps1 -Mode docker -NoBuild` | **PASS** — four healthy again; scan history preserved |
| Fresh-machine bootstrap | `.env` copied from `.env.example` (placeholder key), then `start-lab.ps1 -NoBuild` | **PASS** — placeholder detected, 64-hex key generated, ZAP + backend recreated, four services `healthy`; `start-docker.ps1`/`stop-lab.ps1` no longer abort on native stderr under PowerShell 5.1 |
| Docker portability scan | `POST /api/scans` `{juice-shop, checks_only, deep}` after rebuild | **PASS** — `8bb01c0f…`, `completed`, 6 findings, all four services `healthy` |
| Build context hygiene | `.dockerignore` (root + `frontend/`) | **PASS** — `.venv` (74.7 MB), `node_modules` (83.7 MB), `.runtime` (544 MB), `data/`, `reports/`, `.env` excluded from the context |
| Containerised health | `GET http://127.0.0.1:8080/api/health` | **PASS** — `status=ok`, `zap=true`, `ai=true`, `db=true` |
| Containerised passive scan | `POST /api/scans` through nginx | **PASS** — `e2084a2e26f24b5e968a63a48e506c96`, `completed`, 208 s, 23 findings |
| Containerised AI triage | `qwen2.5:1.5b-instruct` via `host.docker.internal` | **PASS** — `completed`, 6/6 capped findings |
| Containerised reports | HTML + PDF through nginx | **PASS** — 70,427 B HTML, 38,117 B PDF, `%PDF-` |
| Containerised human review | `PATCH /api/findings/{id}/review` | **PASS** — `confirmed`, severity unchanged, `reviewed_at` set |
| SENTINELAI passive scan | scan `36a1f2def233484092bfa6fa7391a904` | **PASS** — 23 findings, AI completed; recon `TypeError` found and fixed |
| SENTINELAI checks-only scan | scan `43a7c99e364140c08095d01d40712cb5` | **PASS** — 5 findings, AI completed, no recon warning |
| Attack-surface API | `GET /api/scans/43a7…/resources` | **PASS** — 11 resources, 8 endpoints, 4 API candidates, 2 pages, 2 files, 3 scripts |
| Comparison API | `GET /api/scans/43a7…/compare` | **PASS** — 0 new, 18 resolved, 5 persistent, posture delta +64.6 |
| Recon quality re-run | scan `818c2e6e2a9e45c8a80f796aae2d4082` | **PASS** — 6 genuine resources, 0 false OpenAPI/SPA resources, Angular 0.8 fingerprint, no warning |
| HTML reports | both scans downloaded | **PASS** — 74,792 B and 38,689 B; required sections present |
| PDF reports | both scans downloaded | **PASS** — `%PDF-1.4`, 39,676 B and 23,698 B |
| AI remediation | `POST /api/findings/b4d9…/remediation` | **PASS** — completed, model/prompt recorded, advice retrievable |
| Snippet non-storage | unique marker + full SQLite text-column search | **PASS** — marker absent from response, stored advice and database |
| Twelve-section navigation | production build + live browser inspection | **PASS** — all 12 routes render; no failed API requests on loaded pages |

Exact scan ids from the verified runs: native `4fcbb630875c4e32b244842edb12368e` (300 s) and Docker
`e2084a2e26f24b5e968a63a48e506c96` (208 s).

Severity distribution: `critical 0, high 0, medium 17, low 3, informational 3`.

---

## H. Installation and configuration

| Component | Version | Location |
| --- | --- | --- |
| Python | 3.13.15 | system + project `.venv` |
| Node.js | 26.13.0 | `%LOCALAPPDATA%\tools\node-v26.13.0-win-x64` |
| Temurin JDK | 17.0.20.1 | `%LOCALAPPDATA%\tools\jdk-17` |
| OWASP ZAP | 2.17.0 | `%LOCALAPPDATA%\tools\ZAP_2.17.0` |
| Juice Shop | 20.3.0 | `%LOCALAPPDATA%\tools\juice-shop-20.3.0` |
| Ollama | 0.40.13 | `%LOCALAPPDATA%\Programs\Ollama` |
| Model | qwen2.5:1.5b-instruct (986 MB) | Ollama store |
| Docker Desktop | 4.97.0 (CLI 29.9.2, Compose 5.6.1) | `C:\Program Files\Docker\Docker` |
| WSL runtime | 3.0.3, default version 2 | Windows optional component + Store package |

Runtime commands:

```powershell
.\scripts\start-juice-shop.ps1     # 127.0.0.1:3000
.\scripts\start-zap.ps1            # 127.0.0.1:8080, key from .env
.\scripts\start-backend.ps1        # 127.0.0.1:8000
.\scripts\start-frontend.ps1       # Vite dev server
.\scripts\stop-native.ps1          # stop backend/ZAP/Juice Shop (Ollama stays up)
.\scripts\start-docker.ps1         # Docker mode: start engine, wait, print versions
```

Configuration highlights in `.env`: `LAB_NETWORK_MODE=native`, `ZAP_BASE_URL=http://127.0.0.1:8080`,
`OLLAMA_BASE_URL=http://127.0.0.1:11434`, `AI_ENABLED=true`, generated 64-hex `ZAP_API_KEY`.

**Docker status: verified.** Docker Desktop **4.97.0** (`C:\Program Files\Docker\Docker`), CLI/server
**29.9.2**, Compose **v5.6.1**, WSL runtime **3.0.3** (`docker-desktop` distro, default version 2). After the
post-install reboot, `vmcompute` is running and `docker info` succeeds with context `desktop-linux`. The
stack was built and started:

```powershell
.\scripts\start-docker.ps1     # engine already up after the reboot; prints versions
.\scripts\start-lab.ps1 -Mode docker
docker compose ps              # juice-shop, zap, backend healthy; frontend up
```

Results: `GET http://127.0.0.1:8080/api/health` returned `status=ok`, `zap=true`, `ai=true`, `db=true`.
Scan `e2084a2e26f24b5e968a63a48e506c96` completed in 208 s with 23 findings and 6/6 AI analyses; reports were
70,427 B (HTML) and 38,117 B (PDF). A full `stop-lab.ps1` → `start-lab.ps1 -Mode docker -NoBuild` cycle
brought all four services back to `healthy`, and the scan plus its 23 findings persisted in `data/`.

`install-docker.ps1` (elevated) runs `wsl --install --no-distribution`,
so a bare machine reaches the same configuration. Compose reads `OLLAMA_DOCKER_BASE_URL` (default
`http://host.docker.internal:11434`) instead of `OLLAMA_BASE_URL`; Docker Desktop proxies that name to
loopback Ollama, so the previously documented `OLLAMA_HOST` rebind was **not** needed.

Two Compose defects were found and fixed during this run:

- The distroless Juice Shop image has no `/bin/sh`, so `CMD-SHELL` healthchecks fail. The check now runs
  `/nodejs/bin/node -e "fetch(...)"` directly.
- ZAP applies `api.addrs` to both the request `Host` header and the source address. The final allow-list is
  `(localhost|127\.0\.0\.1|zap|172\.28\.0\.[0-9]+)(:[0-9]+)?`; ZAP still publishes no host port.

---

## I. Limitations and known gaps

1. **Docker Desktop dependency.** The Compose lab was executed and verified on this machine, but it still
   requires Docker Desktop and its WSL distro; on a host without virtualisation the native launcher is the
   fallback. Scans work without AI in both modes.
2. **Passive coverage only.** No active ZAP scanning, exploitation, business-logic or client-side testing.
3. **Authenticated scanning is not implemented.** Login flows, session-cookie/bearer-token injection, custom
   authentication headers and session-expiration handling are designed for but not delivered. Protected pages
   are assessed only if reached unauthenticated.
4. **No user accounts or RBAC.** There is no login, role model or tenant isolation. The API must remain
   loopback-bound and must not be exposed to an untrusted network.
5. **Small AI evaluation.** One real model, six triaged findings and a small number of remediation calls; not a
   benchmark.
6. **Attack-surface discovery is bounded.** No subdomain enumeration, path brute force, exhaustive JavaScript
   bundle parsing or authentication bypass. SPA fallbacks are rejected, but non-JSON OpenAPI/YAML documents are
   not parsed in this release.
7. **No connection-level IP pinning**, so a determined DNS-rebinding attack against the native path is not
   fully excluded.
8. **No API authentication/CSRF protection**; the API is intentionally loopback-only.
9. **Single-language UI** and no PDF accessibility tagging.
10. **Reports have no retention policy**; archives accumulate.
11. **Monitoring uses the single scan worker**, so a due schedule can be delayed while another scan runs.
12. **Audit log is append-only at application level**, not tamper-proof against direct SQLite filesystem access.
13. **Automatic PDF download depends on the browser.** The queue is per-browser `localStorage`, the watcher only
    runs while a SENTINELAI page is open, and browser download settings can block the file. The manual PDF link
    and the Reports page remain the authoritative path. Schedule-created scans are never auto-downloaded.
14. **Resolution roadmaps are deterministic, not site-specific.** They are derived from rule/category metadata
    and can give safe operational guidance, but they cannot know the application's framework, deployment or
    exploitability. They do not replace the optional AI proposal or an authorised human retest.
15. **The 55-second budget trades coverage for speed.** Large or slow targets can hit it and complete with
    explicitly partial results and a warning. Raise `SCAN_MAX_DURATION_SECONDS`, `ZAP_PASSIVE_WAIT_SECONDS`
    and `RECON_MAX_PAGES` for a thorough run, accepting a longer runtime.
16. **AI triage is asynchronous by default.** A PDF downloaded at the moment of completion can show AI as
    `pending`; download it again after the background model finishes. The scan itself never waits or fails
    because of the model.
17. **Report sharing is client-side.** There is no backend mail or social integration. Links point at the
    current SENTINELAI origin and only resolve for someone who can reach it; provider sites may cache or publish
    the link. Share the PDF instead for external recipients, and treat target names and severity counts as a
    disclosure.

---

## J. Issues found and fixed during verification

1. `PY-TRN-001` was emitted once per path instead of once per origin → deduplicated with a regression test.
2. CWE ids were inconsistent (`CWE-693` vs `693`) → stored as bare numbers, prefixed only in presentation.
3. Findings explorer displayed UTC while the rest of the UI used local time → API returns ISO timestamps.
4. `npm run preview` was pinned to the wrong port → corrected to 4173.
5. Relative `.env` paths resolved against the process CWD, so starting uvicorn from `backend/` raised
   “Knowledge base not found” → paths now resolve against the project root.
6. Juice Shop 20.3.0 ships no `.exe`, and `tar.exe` skipped ZIP entries → documented `Expand-Archive` and
   `node build/app.js`; added `scripts/start-juice-shop.ps1`.
7. `scripts/start-zap.ps1` initially passed a PowerShell array to `Start-Process`, which stripped quotes and
   produced `java ... " -daemon ..."`; ZAP started in GUI mode and never bound the API. The launcher now
   builds one correctly quoted `cmd.exe` command line; verified with a cold start.
8. The Juice Shop container image is distroless, so the Compose `CMD-SHELL` healthcheck failed with
   `stat /bin/sh: no such file or directory` → replaced with a direct `/nodejs/bin/node` healthcheck.
9. ZAP `api.addrs` filters both `Host` and source address; `172.28.0.*` alone rejected the image healthcheck
   and loopback alone rejected the backend → allow-list widened to
   `(localhost|127\.0\.0\.1|zap|172\.28\.0\.[0-9]+)(:[0-9]+)?`, still without publishing a host port.
10. Reconnaissance crashed with `TypeError: unsupported operand type(s) for *: 'NoneType' and 'int'` because
    the queue cap used `max_pages` instead of the resolved `page_limit`. Fixed in `recon.py` and covered by
    `test_recon_uses_configured_limits_when_arguments_are_omitted`.
11. A discovered link that was later fetched created two resource rows instead of enriching the first.
    The resource store now merges on `(method, url)` and applies the response status/content type/auth flag.
12. A single-page application returning `index.html` for every path produced false OpenAPI/Swagger and
    sitemap/robots discoveries. Well-known files are now accepted only when their body matches the expected
    format; regression tests cover the SPA fallback.
13. Juice Shop's Angular stack was not fingerprinted because the root page has no `ng-version` attribute.
    `<app-root>`/`<router-outlet>` markers now produce an Angular fingerprint (0.8) with evidence.
14. The remediation page requested advice for every selected finding, producing a benign 404 console message
    when no proposal existed. Finding summaries now expose `has_remediation`, and the page only fetches stored
    advice when it exists.
15. After a container recreate during verification, concurrent API requests intermittently returned
    `500 unable to open database file`. A standalone probe showed that new SQLite connections could not create
    WAL/SHM files on the Docker Desktop bind mount, while `immutable=1` and a copy on the container filesystem
    worked. `docker compose restart backend` remounted `./data` and 40 concurrent verification requests then
    passed. This is an environmental Docker Desktop/WSL bind-mount issue, documented in troubleshooting; the
    application code and schema are unchanged. A native deployment or a named data volume avoids it.
16. A first implementation of automatic PDF delivery could have downloaded twice if the watcher polled again or
    the page was reloaded just after completion. The queue entry is now removed **before** the download request,
    and verified against scan `31c9cf14…`: the backend logged exactly one request and the queue was empty.
17. The remediation page still issued a benign 404 on its first render because the advice effect ran before the
    finding list (with `has_remediation`) had loaded. It now waits for the list and only fetches stored advice
    when it exists. Re-verified with zero console errors and zero failed API requests.
18. Moving AI triage to a background executor initially left the completed scan's `stage` string at
    "Completed; AI triage continues in the background" after triage had finished. The background worker now
    resets `stage` to `Completed` when it exits, while leaving status, progress and timestamps untouched.
19. The first deadline implementation only clipped the ZAP passive wait. The budget is now threaded through the
    Python checks, the recon crawler (per-page and well-known-file loops) and the ZAP spider/passive loops, so
    every stage can stop at the same wall-clock deadline. A test asserts that a blocking model cannot delay
    scan completion.
20. The PDF download could appear to do nothing even though the endpoint was healthy. `GET
    /api/scans/{id}/report/pdf?download=true` returned `200`, `application/pdf`,
    `Content-Disposition: attachment` and a valid `%PDF-` body for all twelve most recent completed scans, but a
    plain anchor relies on the browser honouring that header; some browsers and extensions instead open the PDF
    inline or ignore the click. `downloadReportPdf` now fetches the file as a blob, checks the status, content
    type and non-empty body, and saves it through a temporary `<a download>` element. If fetching is blocked it
    falls back to direct navigation, which still receives the attachment header. `PdfDownloadButton` shows
    `Preparing PDF…`, then a success message or the actual HTTP/network error, so a failure is never silent. The
    scan-detail **PDF** button, the Reports-page **Download PDF** button and the share-menu item all use it;
    each was verified to produce `sentinelai-<id>-report.pdf` (22,781 B, `%PDF-`) with a visible success message.
21. Sharing was spread across a panel of separate buttons. It is now one **Share report** button that opens a
    single accessible menu (`aria-haspopup`, `aria-expanded`, `aria-controls`, Escape and outside-click close)
    containing Email, Gmail, WhatsApp, Telegram, Facebook, LinkedIn, X, Copy summary, Download PDF and — where the
    browser supports it — Share file. The message remains counts and links only, nothing is sent automatically,
    and no provider-specific backend code was added. Verified in the production UI: one button, nine menu items
    (plus Share file in headless Chrome) and zero console errors.
22. **Docker setup was not one-command on a fresh machine.** Three separate defects:
    (a) `start-lab.ps1` and `stop-lab.ps1` run with `$ErrorActionPreference='Stop'`, and PowerShell 5.1 converts
    native stderr into a terminating error — Docker prints normal progress ("Container … Running",
    "Container … Stopped") to stderr, so the launcher aborted mid-start and `stop-lab.ps1` threw. Every Docker
    call now goes through a helper that captures stderr as text and trusts only `$LASTEXITCODE`;
    `start-docker.ps1`'s engine probe got the same treatment, so it can actually fall back to launching Docker
    Desktop when the engine is down.
    (b) A `.env` copied straight from `.env.example` kept the placeholder `ZAP_API_KEY`, and Compose refused to
    start with `set ZAP_API_KEY in .env`. The launcher now detects the placeholder (or an empty key) and
    generates a 64-character hex key.
    (c) `Set-Content -Encoding UTF8` writes a BOM on PowerShell 5.1, which can hide the first key from `.env`
    parsers; the file is now written as UTF-8 without BOM.
    Also added `.dockerignore` at the root and in `frontend/` so the daemon no longer receives `.venv`
    (74.7 MB), `node_modules` (83.7 MB), `.runtime` (544 MB), scan data or reports on every build.
23. The quick start led with the Windows-native path (Python + Node + a prepared `.venv`), which cannot be
    reproduced on another machine. README §8 is now a single **Quick start** with Docker Compose first
    (`start-lab.ps1` on Windows, `docker-up.sh` on macOS/Linux, no Python/Node needed) and the native path as
    §8.2. `-Reset` was added to recreate containers without touching host data.
24. **`.gitignore` hid an application package.** The unanchored `reports/` rule matched `backend/app/reports/`
    as well as the generated report directory, so the first GitHub Actions run failed on a fresh checkout with
    `ModuleNotFoundError: No module named 'app.reports'`. Runtime paths are now anchored (`/data/`, `/reports/`,
    `/logs/`, `/.runtime/`) and the package is tracked. A fresh `git clone` then ran **506 passed** and both
    workflows (CI and Publish container images) went green on the same commit.

---

## K. Ethics, legal and attribution

- Verification by the author used only the deliberately vulnerable Juice Shop lab on the local machine. No
  authorised third-party domain was supplied to the author, so no third-party scan was executed as part of the
  verification evidence in this report.
- The local database is operator-controlled. Custom scans created interactively by the operator are their own
  responsibility; they are not part of the verification evidence here and their authorisation is not asserted by
  this report. The scanner records each custom scan's `authorization_confirmed` attestation for audit.
- Custom-target unit tests use mocked DNS; no external host is contacted by the test suite.
- Juice Shop is used under its own licence; ZAP, Ollama, Temurin and Node.js retain their licences.
- The tool must not be pointed at systems without written authorisation; the allow-list and the authorisation
  dialog are technical controls, not legal authorisation. The operator remains responsible for every scan.

---

## L. Conclusion and next steps

The project meets its objective on both paths. The native lab and the Docker Compose lab were each run with
real ZAP rules, real Juice Shop, deterministic checks, optional local-LLM explanations, human review and both
report formats, without overstating confidence. The SENTINELAI extension adds reconnaissance, continuous
monitoring, comparison, AI remediation and a twelve-section dashboard, all exercised against the real local
lab; authenticated scanning, RBAC and active ZAP remain explicitly documented limitations rather than being
simulated.

Recommended next steps, in order:

1. Implement authenticated scanning with encrypted credential storage, session-expiration handling and an
   explicit authenticated-target scope model; then add a passive authenticated ZAP context.
2. Add API authentication and role-based access control before any non-loopback deployment.
3. Keep both launchers covered by the smoke checks (`start-docker.ps1`, `start-lab.ps1 -Mode docker`,
   `stop-lab.ps1`, `stop-native.ps1`) after Docker Desktop or WSL updates, since the stack depends on both.
4. Benchmark a larger local model (for example a 7B quantised tag) on the same six findings.
5. Add controlled active ZAP scanning behind an explicit per-scan opt-in, rate limits and a kill switch.
6. Replace the AI cap with a queue/worker so long CPU triage does not extend scan duration.

---

## M. SENTINELAI usage and extension evidence

### Start and scan

```powershell
cd C:\Users\lenovo\llm-web-security-scanner
.\scripts\start-docker.ps1
.\scripts\start-lab.ps1 -Mode docker
```

Open <http://127.0.0.1:8080>. A first authorised scan:

```powershell
$body = @{
  target_id = "juice-shop"
  mode = "checks_only"
  authorization_confirmed = $true
} | ConvertTo-Json
$scan = Invoke-RestMethod -Method Post http://127.0.0.1:8080/api/scans `
  -ContentType "application/json" -Body $body
Invoke-RestMethod "http://127.0.0.1:8080/api/scans/$($scan.id)"
```

For an authorised external target, use `target_id="custom"`, a URL such as
`https://example.com:8443/admin`, and `authorization_confirmed=$true`. Never scan a host without permission.

### Inspect the extension

```powershell
# Attack surface and technologies
Invoke-RestMethod "http://127.0.0.1:8080/api/scans/$($scan.id)/resources" | ConvertTo-Json -Depth 6

# New / resolved / persistent findings versus the previous completed scan
Invoke-RestMethod "http://127.0.0.1:8080/api/scans/$($scan.id)/compare" | ConvertTo-Json -Depth 6

# AI remediation (optional; never stores the snippet)
$advice = @{ language = "javascript"; context = "Express + Angular"; code_snippet = "app.use(helmet());" } |
  ConvertTo-Json
Invoke-RestMethod -Method Post "http://127.0.0.1:8080/api/findings/<finding-id>/remediation" `
  -ContentType "application/json" -Body $advice

# Monitoring
Invoke-RestMethod http://127.0.0.1:8080/api/monitoring
Invoke-RestMethod "http://127.0.0.1:8080/api/audit?limit=20"
Invoke-RestMethod http://127.0.0.1:8080/api/settings
```

### Evidence recorded in this delivery

| Artefact | Observation |
| --- | --- |
| Scan `43a7c99e364140c08095d01d40712cb5` | 5 findings, AI completed, no warning |
| Resources for `43a7…` | 11 resources, 8 endpoints, 4 API candidates, 2 pages, 2 files, 3 scripts |
| Comparison for `43a7…` | 0 new, 18 resolved, 5 persistent, posture delta +64.6 |
| Scan `818c2e6e2a9e45c8a80f796aae2d4082` | 6 genuine resources, Angular 0.8 fingerprint, 0 false OpenAPI/SPA resources |
| HTML reports | 74,792 B and 38,689 B; new sections present |
| PDF reports | `%PDF-1.4`, 39,676 B and 23,698 B |
| AI remediation | completed, model `qwen2.5:1.5b-instruct`, prompt v1.0.0 |
| Snippet marker | absent from response, stored advice and all SQLite text columns |
| Resolution roadmap | scan `31c9cf14…` finding `0a5db331…`: rule-specific PY-HDR-001; ZAP `d6a06a62…`: CSRF category; 404 and generic fallback tested |
| Automatic PDF delivery | scan `31c9cf14…`: one `report/pdf?download=true` 200, queue cleared, toast shown, no duplicate request |
| Fast passive scan | `7e9eeb7b…`: completed, **13.8 s**, 23 findings, `ai_status=pending` at completion, later `completed` (6/6) with stage `Completed` |
| Fast checks-only scan | `b3e3c63f…`: completed, **1.2 s**, 5 findings |
| Background AI | `7e9eeb7b…`: findings moved from `pending` to `completed` (6/6); scan status/progress/duration unchanged |
| Report sharing | production UI: one Share report menu with 7 provider links, Copy summary, native share and Download PDF; share text contains counts and a link only |
| PDF download | production UI: blob download completed for scan-detail, Reports-page and share-menu buttons; valid `%PDF-` file; success message shown |
| Share screenshot | `docs/screenshots/12-share-report.png` |
| Backend suite | 173 passed, 1 deprecation warning |
| Frontend build | TypeScript clean; 675 modules; 789.46 kB JS / 214.92 kB gzip; Vite chunk-size advisory only |
