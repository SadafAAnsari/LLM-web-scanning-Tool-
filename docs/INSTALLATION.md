# Installation and Setup Guide — SENTINELAI

Complete Windows setup for **SENTINELAI — Universal LLM-Assisted Automated Web Application Security Scanner**.

There are two supported topologies:

- **Native** — Python, Node.js, Juice Shop (and optionally ZAP/Ollama) run directly on Windows. This is the
  path used for the verification described in `README.md §21`.
- **Docker Compose** — all four services run in containers. Requires Docker Desktop with WSL2 and
  administrator rights.

A working deployment provides twelve dashboard sections: overview, new scan, scan history, live scan monitor,
vulnerability management, attack surface, AI security analyst, AI remediation, continuous monitoring, reports,
integrations and settings/audit.

---

## 1. Software matrix

| Software | Required | Version used | Purpose | Download |
| --- | --- | --- | --- | --- |
| Windows | Yes | 11 Pro 10.0.26300 | Host OS | preinstalled |
| Python | Yes | 3.13.15 | FastAPI backend, scanner | <https://www.python.org/downloads/windows/> |
| Node.js | Yes | v26.13.0 LTS | React/Vite build | <https://nodejs.org/en/download> |
| OWASP Juice Shop | Yes | 20.3.0 | Authorised vulnerable target | <https://github.com/juice-shop/juice-shop/releases/tag/v20.3.0> |
| OWASP ZAP | Optional* | 2.17.0 | Passive spider + rules | <https://www.zaproxy.org/download/> |
| Temurin JDK | With ZAP | 17.0.20.1 | Java runtime for ZAP | <https://adoptium.net/temurin/releases/?version=17> |
| Ollama | Optional | 0.40.13 | Local LLM triage | <https://ollama.com/download/windows> |
| qwen2.5:1.5b-instruct | Optional | 1.5B | AI model (~1 GB) | `ollama pull qwen2.5:1.5b-instruct` |
| Docker Desktop | Alternative | 4.97.0 + WSL2 | Container deployment | <https://docs.docker.com/desktop/setup/install/windows-install/> |
| Git | Optional | any | Clone/version control | <https://git-scm.com/download/win> |

\* ZAP is required for the `passive` mode. `checks_only` works without it.

> **Verified on the build machine (Windows 11 Pro, standard user):** Temurin JDK 17, ZAP 2.17.0
> (Crossplatform ZIP), Juice Shop 20.3.0, Ollama 0.40.13 and `qwen2.5:1.5b-instruct` were installed
> per-user and executed. A real passive scan against Juice Shop produced 23 findings and six completed AI
> analyses. **Docker Desktop 4.97.0 and WSL 3.0.3 are installed and the full Compose stack has been
> executed** after the post-install reboot activated the VM Platform: four healthy containers, `docker info`
> on server 29.9.2, Compose v5.6.1, a containerised passive scan (`e2084a2e26f24b5e968a63a48e515c96`,
> 23 findings in 208 s), AI triage and both reports.

---

## 2. Step-by-step setup (native)

### Step 1 — Install Python

1. Download Python 3.13 from python.org.
2. Tick **Add python.exe to PATH** during installation.
3. Verify:

```powershell
python --version
```

### Step 2 — Install Node.js

Install the LTS Windows installer, or use a per-user ZIP (no admin rights):

```powershell
# Example per-user ZIP layout used on the build machine
$node = "$env:LOCALAPPDATA\tools\node-v26.13.0-win-x64"
$env:PATH = "$node;$env:PATH"
node --version
npm.cmd --version
```

The helper scripts detect this directory automatically. If PowerShell refuses to run `npm.ps1`, always call
`npm.cmd`.

### Step 3 — Get the project

```powershell
cd C:\Users\lenovo
# if delivered as a ZIP, extract it; if from Git:
git clone <repository-url> llm-web-security-scanner
cd llm-web-security-scanner
```

### Step 4 — Create the Python environment

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

Or run the helper, which also installs frontend packages:

```powershell
.\scripts\setup.ps1
```

Verify the backend imports:

```powershell
cd backend
..\.venv\Scripts\python.exe -c "import app.main; print('OK', app.main.APP_VERSION)"
cd ..
```

### Step 5 — Install frontend packages and build

```powershell
cd frontend
npm.cmd ci
npm.cmd run build
cd ..
```

A successful build ends with `✓ built in ...` and exits with code 0. The Vite chunk-size advisory (the main
JS bundle is about 784 kB) is expected and non-fatal for this local lab.

### Step 6 — Create `.env`

```powershell
Copy-Item .env.example .env
```

Generate a ZAP API key:

```powershell
-join ((48..57) + (97..102) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
```

Put it in `.env`:

```ini
ZAP_API_KEY=<generated-value>
LAB_NETWORK_MODE=native
OLLAMA_BASE_URL=http://127.0.0.1:11434

# Attack-surface and monitoring controls (defaults shown)
RECON_ENABLED=true
RECON_MAX_PAGES=6
RECON_MAX_RESOURCES=300
MONITORING_ENABLED=true
MONITORING_POLL_SECONDS=60
MONITORING_MAX_SCHEDULES=50

# Scope controls (defaults shown; never enable private targets without authorisation)
ALLOW_CUSTOM_TARGETS=true
ALLOW_PRIVATE_TARGETS=false
```

For the Docker topology use `LAB_NETWORK_MODE=docker` and
`OLLAMA_BASE_URL=http://host.docker.internal:11434`.

### Step 7 — Start Juice Shop

Download the Windows release (about 129 MB):

<https://github.com/juice-shop/juice-shop/releases/download/v20.3.0/juice-shop-20.3.0_node26_win32_x64.zip>

Extract it to `%LOCALAPPDATA%\tools\juice-shop-20.3.0`. Use `Expand-Archive` or Explorer: this archive
contains entries that `tar.exe` skips, leaving an incomplete tree. There is **no** `.exe` in the 20.3.0
release; start the compiled Node app instead:

```powershell
.\scripts\start-juice-shop.ps1
# equivalent to: cd $env:LOCALAPPDATA\tools\juice-shop-20.3.0; node build/app.js
```

Confirm <http://127.0.0.1:3000> shows the “OWASP Juice Shop” title before scanning. The verified run used
Node v26.13.0 and this exact release.

### Step 8 — Start ZAP (only for `passive` mode)

No administrator rights are needed with the Crossplatform ZIP:

```powershell
# One-time: Temurin JDK 17 -> %LOCALAPPDATA%\tools\jdk-17
#           ZAP_2.17.0_Crossplatform.zip -> %LOCALAPPDATA%\tools\ZAP_2.17.0
.\scripts\start-zap.ps1
```

The script sets `JAVA_HOME`, binds the API to `127.0.0.1:8080`, uses `.runtime\zap` as session directory
and reads `ZAP_API_KEY` from `.env`. The first start downloads add-ons (51 on the verified machine), which
takes a few minutes; `plugin\` is empty in the ZIP.

Manual equivalent:

```powershell
$env:JAVA_HOME = "$env:LOCALAPPDATA\tools\jdk-17"
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
& "$env:LOCALAPPDATA\tools\ZAP_2.17.0\zap.bat" `
    -daemon -host 127.0.0.1 -port 8080 `
    -config api.key=YOUR_KEY `
    -config api.addrs.addr.name=127.0.0.1 `
    -config api.addrs.addr.regex=false
```

Verify:

```powershell
$key = (Select-String -Path .env -Pattern '^ZAP_API_KEY=(.*)$').Matches.Groups[1].Value
Invoke-RestMethod "http://127.0.0.1:8080/JSON/core/view/version/?apikey=$key"
```

Expected: `version: 2.17.0`.

### Step 9 — Install Ollama and the model (optional)

1. Run the Windows installer from <https://ollama.com/download/windows> (silent:
   `OllamaSetup.exe /VERYSILENT /NORESTART /SUPPRESSMSGBOXES`).
2. Open a new terminal:

```powershell
ollama pull qwen2.5:1.5b-instruct
ollama list
Invoke-RestMethod http://127.0.0.1:11434/api/tags
```

The model is 986 MB. On the verified CPU-only laptop each triage takes roughly 30–49 seconds, so automatic
triage is capped at six findings (`AI_MAX_FINDINGS_PER_SCAN`) and runs **after** the scan completes
(`AI_TRIAGE_ASYNC=true`). The scan itself is therefore not delayed by the model: `ai_status` stays `pending`
and becomes `completed` (or `partial`/`unavailable`/`failed`) in the background.

If you skip this step, set `AI_ENABLED=false` or leave it `true`; the UI will show AI as unavailable and
scans will still work.

### Step 10 — Start the application

```powershell
# Terminal 1
.\scripts\start-backend.ps1

# Terminal 2
.\scripts\start-frontend.ps1
```

| URL | Service |
| --- | --- |
| <http://127.0.0.1:5173> | React UI (dev) |
| <http://127.0.0.1:8000/docs> | Swagger UI |
| <http://127.0.0.1:8000/api/health> | Health check |
| <http://127.0.0.1:3000> | Juice Shop |

### Step 11 — Run a scan

1. Open the UI → **New scan**.
2. Select **OWASP Juice Shop (bundled lab)**, or choose **Your authorised website** and enter a public
   domain such as `example.com`. Only use a site you own or have written permission to test.
3. Select `passive` (if ZAP is up) or `checks_only`.
4. Choose a **Scan depth**: `Standard` (default) or `Deep discovery`. Both use the same 55-second budget;
   deep adds a wider crawl, JavaScript bundle parsing, a short curated endpoint list, a query-string
   parameter inventory and one CORS observation. The choice is shown in the scope summary and stored on the
   scan, so the report records which profile produced the results.
5. Press **Start passive scan**. A warning dialog opens; tick the authorisation confirmation to enable the
   **Confirm and start scan** button. The API rejects custom-target scans without this attestation.
6. Before confirming, check the **Report delivery** panel. **Download the PDF report automatically when this
   scan completes** is enabled by default and saved in this browser; clear it if you prefer manual downloads.
7. Follow progress on the scan detail page or the **Live scan monitor**, which polls the backend every
   three seconds and shows only real worker state.
8. Review the **Attack surface** page: discovered resources, forms, parameters, API/GraphQL candidates,
   sensitive/auth-required flags, tested/untested coverage and technology fingerprints with evidence.
9. Open findings, read evidence, and use the deterministic **Resolution roadmap & hints** for a safe fix plan.
   Record a human review.
10. Optionally generate an **AI remediation** proposal. If automatic download was enabled, the PDF downloads
    once when the scan completes; otherwise use the **PDF** button or the Reports page.
11. Use the single **Share report** button on the completed scan or the Reports page. It opens a menu with
    prepared Email, Gmail, WhatsApp, Telegram, Facebook, LinkedIn and X messages, Copy summary, Download PDF
    and (where supported) the native share sheet. Nothing is sent automatically; the summary contains counts
    and a link, never finding evidence. The PDF download uses a blob with a direct fallback and shows success
    or the actual error.

A scan normally finishes well inside one minute on the bundled lab. A 55-second wall-clock budget
(`SCAN_MAX_DURATION_SECONDS`) covers the Python checks, reconnaissance and ZAP; a slow target produces
explicitly partial results with a warning instead of a hung scan. Because AI triage is asynchronous, a PDF
downloaded at completion can show AI as `pending`; download it again after triage finishes for the full
narrative.

### Step 12 — Attack surface, monitoring and remediation

**Attack surface (per scan).** Reconnaissance is enabled by default (`RECON_ENABLED=true`) and runs inside
both scan modes. It is a bounded same-scope crawl: every discovered URL is revalidated by the scope guard
before it is fetched or stored, no subdomains are enumerated, and SPA fallbacks are not recorded as API
documents. Tune it with `RECON_MAX_PAGES` (default 6, hard cap 40) and `RECON_MAX_RESOURCES` (default 300).

The **deep** depth raises those limits (`DEEP_RECON_MAX_PAGES=25`, `DEEP_RECON_MAX_RESOURCES=800`), fetches up
to `DEEP_JS_ASSETS=10` same-origin JavaScript bundles to extract API paths, probes up to
`DEEP_DISCOVERY_PATHS=14` entries from a fixed conventional list (`/api`, `/graphql`, `/health`,
`/.well-known/security.txt`, …), inventories query-string parameters and sends one CORS observation
(`Origin: https://sentinelai.invalid` → `PY-COR-001`). The list is conventional paths, not a brute-force
wordlist; there is no payload, fuzzing, credential use or exploitation, and every request is a plain `GET`
that still passes the scope guard. Set `DEEP_DISCOVERY_ENABLED=false` to keep the wider crawl and JavaScript
analysis without the curated probes. The raw API is:

```powershell
Invoke-RestMethod "http://127.0.0.1:8080/api/scans/<scan-id>/resources" | ConvertTo-Json -Depth 6
```

**Comparison.** Compare the latest completed scan with the previous completed scan of the same target:

```powershell
Invoke-RestMethod "http://127.0.0.1:8080/api/scans/<scan-id>/compare" | ConvertTo-Json -Depth 6
```

Findings are matched on stable identity (`source|rule_id|endpoint|parameter`), so an evidence change is not
reported as a new vulnerability. The response includes new/resolved/persistent counts and the posture delta.

**Continuous monitoring.** Create a schedule from the **Continuous monitoring** page or the API. Creation
requires `authorization_confirmed=true`; every run is a normal scope-validated scan.

```powershell
$schedule = @{
  label = "Juice Shop nightly"
  target_id = "juice-shop"
  mode = "checks_only"
  frequency = "daily"
  authorization_confirmed = $true
} | ConvertTo-Json
Invoke-RestMethod -Method Post http://127.0.0.1:8080/api/monitoring `
  -ContentType "application/json" -Body $schedule
```

Pause, resume, run now, revoke (permanent) or delete with the matching `/api/monitoring/{id}/...` routes.
The scheduler runs inside the backend process (`MONITORING_ENABLED=true`, poll interval
`MONITORING_POLL_SECONDS`, cap `MONITORING_MAX_SCHEDULES`). Because there is one scan worker, a due schedule
can be delayed while another scan is running.

**Resolution roadmap and hints.** Every finding detail page and the AI remediation page show a deterministic
roadmap generated from the scanner rule or category. It contains three quick hints, four phases (prepare, fix,
verify, prevent), acceptance criteria, verification steps, pitfalls and authoritative references. It works
when Ollama is unavailable and never replays response evidence. The API is:

```powershell
Invoke-RestMethod "http://127.0.0.1:8080/api/findings/<finding-id>/resolution" | ConvertTo-Json -Depth 6
```

`generated_from` is `rule` for all 14 `PY-*` rules, `category` for recognised ZAP categories and `generic` for
an unknown category. Use **Copy checklist** to paste the acceptance and verification items into a ticket.

**Automatic PDF download.** The New scan page saves a per-browser preference. While a SENTINELAI page stays
open, the global watcher polls only scans queued by that browser, requests
`/api/scans/{id}/report/pdf?download=true` once on completion, clears the queue entry before requesting, and
shows a toast. Failed and cancelled scans are removed without downloading. If the browser is closed, the file
must be downloaded manually from **Reports**. Schedule-created scans are not auto-downloaded.

**AI remediation.** Select a finding on the **AI remediation** page, optionally provide a language, deployment
context and source snippet, then generate advice. The endpoint is
`POST /api/findings/{id}/remediation`. The submitted snippet is used for that request only and is never stored
in the database, reports, audit log or application logs; only the generated advice is stored. Every proposal
is labelled as advisory and requires human review. `GET` returns the latest stored proposal and `404` when
none exists. Finding list responses include `has_remediation`, so the UI only fetches advice that exists.

**Audit and settings.** `GET /api/audit` returns append-only scan, monitoring and remediation events;
`GET /api/settings` returns the effective non-secret configuration. Both are also available in the
**Settings & audit** section.

### Step 13 — Run the tests

```powershell
.\scripts\run-tests.ps1 -Frontend
```

Expected backend result: `526 passed`. The frontend step runs `tsc --noEmit` and a production build; the only
Vite message is its chunk-size advisory.

Custom websites are enabled by default (`ALLOW_CUSTOM_TARGETS=true`). Set it to `false` in `.env` to restrict
the scanner to the bundled lab. A custom target may include a port and a path prefix, for example
`https://example.com:8443/admin`, and public IP literals are accepted. Query strings, fragments, embedded
credentials and traversal sequences are refused. Private, loopback and link-local hosts need
`ALLOW_PRIVATE_TARGETS=true` (off by default) and are intended only for your own staging systems;
cloud-metadata addresses are always blocked. In Docker mode the backend and ZAP containers need outbound
internet access (or a route to your staging network) to reach the site.

---

## 3. Docker Compose setup (alternative)

Docker Desktop 4.97.0 and the WSL runtime 3.0.3 are installed on the verified machine, both Windows features
(`Microsoft-Windows-Subsystem-Linux`, `VirtualMachinePlatform`) report `Enabled`, WSL 2 is the default, and
the post-install reboot activated the VM Platform. The full stack has been executed here: `docker info`
returns server 29.9.2, Compose is v5.6.1, all four services reach `healthy`, and a containerised passive scan
completed with reports and AI triage.

If you are starting from a machine without them, run in an **elevated** PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\install-docker.ps1
```

The script enables both features, runs `wsl --install --no-distribution`, updates WSL, sets version 2 as
default and installs Docker Desktop only when it is missing. A reboot is required before the engine starts.
Before that reboot, `docker info` fails with:

```text
failed to connect to the docker API at npipe:////./pipe/docker_engine
open //./pipe/docker_engine: The system cannot find the file specified.
```

After the reboot:

1. `.\scripts\start-docker.ps1` — starts Docker Desktop and waits for the engine, then prints
   `docker version` / `docker compose version`. `start-lab.ps1` calls it automatically when the engine is
   down. On the very first launch accept Docker Desktop's subscription agreement once.
2. Run `.\scripts\start-lab.ps1`. It creates `.env` with a random `ZAP_API_KEY` if the file is missing (or
   still has the placeholder), defaults `LAB_NETWORK_MODE=docker`, keeps `ALLOW_CUSTOM_TARGETS=true` and
   `ALLOW_PRIVATE_TARGETS=false`, and builds/starts all four services. Stop the native Juice Shop/ZAP first
   with `.\scripts\stop-native.ps1`, because port 3000 is published by the container (Ollama keeps running).
   Leave `OLLAMA_BASE_URL` as the native loopback value: Compose deliberately reads
   `OLLAMA_DOCKER_BASE_URL` instead (default `http://host.docker.internal:11434`) because `127.0.0.1`
   inside a container is the container itself. This default was verified working: Docker Desktop proxies
   `host.docker.internal` to loopback Ollama, so no `OLLAMA_HOST` rebind is normally needed. If the container
   ever reports `ai.available: false`, set the user environment variable `OLLAMA_HOST=0.0.0.0:11434`,
   restart Ollama, and restrict port 11434 with the firewall (the API has no authentication). Scans still
   complete without AI.
3. Start (the first command is the whole quick start; the others are the manual equivalent):

```powershell
.\scripts\start-lab.ps1
# or
docker compose up -d --build
```

On macOS/Linux use `./scripts/docker-up.sh`, which performs the same `.env` bootstrap and health wait.
`.dockerignore` files at the repository root and in `frontend/` keep the build context to a few megabytes
instead of uploading `.venv`, `node_modules` and scan data to the daemon.

4. Open <http://127.0.0.1:8080>.
5. Stop:

```powershell
.\scripts\stop-lab.ps1
```

Ports: Juice Shop `127.0.0.1:3000`, API `127.0.0.1:8000`, UI `127.0.0.1:8080`. ZAP has no host port.

The first start pulls about **1.4 GB** of images (ZAP alone is ~1.15 GB). Two defects were found and fixed
during the first real run: the distroless Juice Shop image needed a direct `/nodejs/bin/node` healthcheck
(no `/bin/sh`), and ZAP's `api.addrs` filter had to accept both the healthcheck host and the backend source
address — final regex `(localhost|127\.0\.0\.1|zap|172\.28\.0\.[0-9]+)(:[0-9]+)?`, still with no host port.

Verification evidence: scan `e2084a2e26f24b5e968a63a48e515c96` (`completed`, 208 s, 23 findings), HTML
70,427 B and PDF 38,117 B, and a `PATCH /api/findings/{id}/review` that saved `confirmed` without changing
the scanner severity.

---

## 4. Script reference

| Script | Purpose |
| --- | --- |
| `scripts/setup.ps1` | Create `.venv`, install requirements, `npm ci`, verify import |
| `scripts/start-backend.ps1` | Run uvicorn on `127.0.0.1:8000` (`-Reload`, `-Port`) |
| `scripts/start-frontend.ps1` | Vite dev (`-Mode dev`) or build + preview (`-Mode preview`) |
| `scripts/start-juice-shop.ps1` | Start Juice Shop from the local release build on `127.0.0.1:3000` |
| `scripts/start-zap.ps1` | Start ZAP daemon on `127.0.0.1:8080` with the `.env` API key |
| `scripts/run-tests.ps1` | pytest (`-Frontend` also builds; `-Detailed` lists tests) |
| `scripts/start-lab.ps1` | Docker stack (`-Mode docker`) or backend-only native (`-Mode native`) |
| `scripts/stop-lab.ps1` | `docker compose down` (`-Volumes`, `-PurgeData`) |
| `scripts/stop-native.ps1` | Stop native backend/ZAP/Juice Shop by project pid/command line (`-WhatIf` to preview) |
| `scripts/start-docker.ps1` | Start Docker Desktop and wait for the engine; prints `docker version` |
| `scripts/install-docker.ps1` | **Elevated only:** enable WSL/VM Platform, install WSL runtime, install Docker Desktop |

If script execution is blocked:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

---

## 5. Verification checklist

| Check | Command | Expected |
| --- | --- | --- |
| Python env | `..\.venv\Scripts\python.exe -c "import app.main"` | no error |
| Backend tests | `.\scripts\run-tests.ps1` | `526 passed` |
| Frontend build | `npm.cmd run build` | exit 0 |
| API up | `Invoke-RestMethod http://127.0.0.1:8000/api/health` | `status: ok` |
| Juice Shop up | `Invoke-WebRequest http://127.0.0.1:3000/` | HTTP 200, title “OWASP Juice Shop” |
| ZAP up | `.\scripts\start-zap.ps1` | `ZAP is ready (version 2.17.0)` |
| ZAP API key in sync | health endpoint shows `zap.available: true` | key matches `.env` |
| Docker quick start | `.env` copied from `.env.example`, then `.\scripts\start-lab.ps1` | placeholder key replaced automatically, four services `healthy`, UI at `:8080` |
| ZAP passive rules | `GET /JSON/pscan/view/scanners/?apikey=…` | 62 rules (after add-on download) |
| Ollama up | `ollama list` | `qwen2.5:1.5b-instruct` listed |
| AI in backend | health endpoint shows `ai.available: true` | model detected |
| Real passive scan | UI or `POST /api/scans` | `completed`, findings > 0 |
| Attack surface | `GET /api/scans/{id}/resources` | resources, summary and fingerprints present |
| Comparison | `GET /api/scans/{id}/compare` | new/resolved/persistent counts and posture delta |
| Reports | scan detail → HTML/PDF | HTML renders, PDF starts with `%PDF-` |
| Resolution roadmap | `GET /api/findings/{id}/resolution` | `generated_from`, 4 phases, 3 hints and references |
| Automatic PDF download | start a UI scan with **Report delivery** checked | exactly one `report/pdf?download=true` 200 and a toast; `sentinelai.pendingPdf` cleared |
| Fast scan | real ZAP + Juice Shop, stopwatch | passive **~14 s**, checks-only **~1–2 s**, deep **~2 s**, under the 55 s budget |
| Deep profile | New scan → **Deep discovery**, then scan detail | depth row shows `Deep discovery`; resources include JS-extracted APIs; findings include `PY-COR-001` when CORS is permissive |
| Background AI | scan detail after completion | `ai_status` `pending` first, `completed` later; scan status/`duration` unchanged |
| Report sharing | completed scan or Reports page | one **Share report** menu with Email, Gmail, WhatsApp, Telegram, Facebook, LinkedIn, X, Copy summary and Download PDF; no evidence in the message |
| PDF download | **PDF** on scan detail, **Download PDF** on Reports, or the share menu | file named `sentinelai-<id>-report.pdf`, valid `%PDF-`, visible success or error message |
| Tab icon | any page, browser tab and `/favicon.ico` | shield icon in the tab; `200 image/x-icon`, `favicon.svg`, `apple-touch-icon.png` and `site.webmanifest` also `200` |
| AI remediation | `POST /api/findings/{id}/remediation` | `completed` or an explicit failure/unavailable status |
| Snippet privacy | submit a unique marker, then search SQLite text columns | marker absent |
| Monitoring | `GET /api/monitoring` | schedules listed with lifecycle state |
| Audit | `GET /api/audit` | scan/monitoring/remediation events |
| Settings | `GET /api/settings` | effective configuration without secrets |
| UI up | browser at `http://127.0.0.1:8080` | all twelve sections render |

Recorded on the verified machine during the SENTINELAI extension: `526 passed`; checks-only scan
`31c9cf1495414d60a7915ae24d59a70e` with 5 findings, automatic PDF delivery (one HTTP 200 request, valid
`%PDF-1.4`, about 22.8 KB) and a rule-specific roadmap; checks-only scan
`43a7c99e364140c08095d01d40712cb5` with 5 findings and no warning; 11 discovered resources; comparison
0 new / 18 resolved / 5 persistent with posture delta +64.6; HTML reports 74,792 B and 38,689 B; PDF
reports 39,676 B and 23,698 B; AI remediation completed with `qwen2.5:1.5b-instruct` (prompt v1.0.0) and a
submitted marker absent from every SQLite text column.

Fast-scan and sharing evidence on the Docker stack: passive scan `7e9eeb7b1c074bd68b3f8a638db81d3d`
completed in **13.8 s** with 23 findings, and checks-only scan `b3e3c63fa3324c1d86ea4e1e61418cef` completed in
**1.2 s** with 5 findings. Both reported `ai_status=pending` at completion; the passive scan's background triage
later reached `completed` (6/6 capped findings) and its stage reset to `Completed`, with status, progress and
duration unchanged.
The production UI showed one **Share report** menu on both the scan detail and Reports pages, containing seven
provider links, Copy summary, Download PDF and native share, and no console errors. The PDF download completed
through the blob path and produced a valid `%PDF-` file; the scan-detail and Reports-page PDF buttons did the
same. The screenshot is [`screenshots/12-share-report.png`](screenshots/12-share-report.png).

**Deep-profile evidence.** Checks-only scan `6317dd53293a4759a87dd3278665ed0c` ran with `depth=deep` against
the bundled lab and completed in **2.2 s**: 6 findings (including `PY-COR-001` informational for `*` without
credentials) and 31 resources / 28 endpoints, 16 of them API, discovered from `main.js`, `polyfills.js` and
`scripts.js` plus the curated probes. Every recorded URL stayed inside the authorised scope and every discovery
request was a plain `GET`. The scan detail page shows the `Depth: Deep discovery` row.

---

## 6. Common installation errors

| Error | Cause | Fix |
| --- | --- | --- |
| `python is not recognized` | PATH not updated | Reinstall with “Add to PATH”, or open a new terminal |
| `Activate.ps1 cannot be loaded` | Execution policy | Use the venv's `python.exe` directly, or `Set-ExecutionPolicy -Scope Process Bypass` |
| `npm.ps1 cannot be loaded` | Execution policy | Call `npm.cmd` |
| `EACCES`/long path errors | Windows path limits | Enable long paths or move the project closer to `C:\` |
| `docker: not found` | Docker Desktop missing or PATH not refreshed | `scripts/start-docker.ps1` falls back to the install directory; or use native mode |
| `open //./pipe/docker_engine: The system cannot find the file specified` | Engine stopped, or VM Platform not active yet | `scripts/start-docker.ps1`; if it persists, reboot and check `wsl --status` |
| `wsl --install` returns “not installed” | No elevation; feature cannot be enabled | Run from an administrator PowerShell |
| WSL: “virtualization is not enabled” | Reboot pending after enabling the features | Reboot, then `wsl --update` and `wsl --set-default-version 2` |
| Containers cannot reach Ollama | Native `OLLAMA_BASE_URL=127.0.0.1` used inside the container | Leave the Compose default (`OLLAMA_DOCKER_BASE_URL` → `host.docker.internal`) |
| Port 3000 already used | Another Juice Shop instance | Stop it, or free the port |
| API intermittently 500 / `unable to open database file` after a container recreate | Docker Desktop/WSL bind mount briefly lost SQLite WAL/SHM support | `docker compose restart backend`, then retry; if it recurs, use native mode or a named volume for `data/` |
| ZAP health is false | Key mismatch | Use the same key in ZAP and `.env` |
| AI unavailable | Ollama not running | Start Ollama; check the base URL |
| No `juice-shop.exe` after unzip | 20.3.0 release is a Node app | Run `node build/app.js` or `scripts/start-juice-shop.ps1` |
| `Archive entry has empty or unreadable filename` | `tar.exe` cannot read this ZIP | Re-extract with `Expand-Archive` or Explorer |
| ZAP API answers but scan fails | Add-ons still downloading | Wait for `plugin\` to fill; check `.runtime\zap.log` |
| AI triage very slow | CPU-only inference | Normal (~49 s/finding for the 1.5B model); lower `AI_MAX_FINDINGS_PER_SCAN` |
| `Knowledge base not found` | Old config resolved paths from CWD | Update to the current `config.py`; paths resolve from the project root |
