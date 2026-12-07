# Configuration reference

All runtime configuration is read from environment variables and, when present,
`.env` at the repository root. Copy `.env.example` to `.env` to start. Relative
paths are resolved against the repository root, not the process working
directory.

Only `ZAP_API_KEY` is required, and only for the `passive` scan mode. Everything
else has a working default.

## Application

| Variable | Default | Meaning |
| --- | --- | --- |
| `ENVIRONMENT` | `development` | `development`, `test` or `production` |
| `LOG_LEVEL` | `INFO` | Python logging level |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated browser origins |
| `LAB_NETWORK_MODE` | `native` | `docker` maps the lab to `juice-shop:3000`, `native` to `127.0.0.1:3000` |

## Storage

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | empty | Explicit SQLAlchemy URL; empty means SQLite in `DATA_DIR` |
| `DATA_DIR` | `./data` | Directory for the SQLite database |
| `REPORTS_DIR` | `./reports` | Directory for archived HTML/PDF reports |
| `APPROVED_TARGETS_FILE` | `config/approved_targets.json` | Bundled target allow-list |
| `KNOWLEDGE_BASE_FILE` | `knowledge_base/security_guidance.json` | Curated guidance for retrieval |

## Scope

| Variable | Default | Meaning |
| --- | --- | --- |
| `ALLOW_CUSTOM_TARGETS` | `true` | Permit an authorised user-supplied website |
| `ALLOW_PRIVATE_TARGETS` | `false` | Permit private, loopback and link-local addresses |
| `REQUEST_TIMEOUT_SECONDS` | `10` | Per-request timeout |
| `MAX_RESPONSE_BYTES` | `512000` | Maximum response body inspected |
| `SCAN_MAX_DURATION_SECONDS` | `55` | Wall-clock budget for checks, recon and ZAP |
| `SCAN_MAX_REQUESTS` | `150` | Request cap for a standard scan |
| `SCAN_CRAWL_DEPTH` | `2` | Crawl depth for a standard scan |
| `SCAN_MAX_CONCURRENCY` | `2` | Concurrent workers for a standard scan |

Cloud-metadata addresses are always blocked, regardless of
`ALLOW_PRIVATE_TARGETS`.

## Reconnaissance and deep profile

| Variable | Default | Meaning |
| --- | --- | --- |
| `RECON_ENABLED` | `true` | Enable passive attack-surface discovery |
| `RECON_MAX_PAGES` | `6` | Pages inspected in a standard scan |
| `RECON_MAX_RESOURCES` | `300` | Resources recorded in a standard scan |
| `DEEP_RECON_MAX_PAGES` | `25` | Pages inspected in a deep scan |
| `DEEP_RECON_MAX_RESOURCES` | `800` | Resources recorded in a deep scan |
| `DEEP_SCAN_MAX_REQUESTS` | `300` | Request cap for a deep scan |
| `DEEP_MAX_CONCURRENCY` | `4` | Concurrent workers for a deep scan |
| `DEEP_JS_ASSETS` | `10` | Same-origin JavaScript bundles inspected |
| `DEEP_DISCOVERY_PATHS` | `14` | Curated paths tried in a deep scan |
| `DEEP_DISCOVERY_ENABLED` | `true` | Enable the curated path list |

The deep profile shares the same wall-clock budget as a standard scan. Every
request is a plain `GET` inside the authorised scope; there is no brute force.

## ZAP

| Variable | Default | Meaning |
| --- | --- | --- |
| `ZAP_API_KEY` | empty | **Required for passive mode**; protects the ZAP API |
| `ZAP_BASE_URL` | `http://zap:8080` | ZAP API base URL |
| `ZAP_TIMEOUT_SECONDS` | `30` | Per-call timeout |
| `ZAP_SPIDER_MAX_CHILDREN` | `5` | Spider branching limit |
| `ZAP_PASSIVE_WAIT_SECONDS` | `40` | Maximum wait for the passive queue |

## Local AI (Ollama)

| Variable | Default | Meaning |
| --- | --- | --- |
| `AI_ENABLED` | `true` | Enable the advisory analysis layer |
| `AI_TRIAGE_ASYNC` | `true` | Run triage after the scan completes |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Local model endpoint |
| `OLLAMA_MODEL` | `qwen2.5:1.5b-instruct` | Model name |
| `OLLAMA_TIMEOUT_SECONDS` | `120` | Per-call timeout |
| `OLLAMA_MAX_RETRIES` | `2` | Retries for transient failures |
| `AI_MAX_INPUT_CHARS` | `6000` | Evidence characters sent to the model |
| `AI_MAX_RETRIEVED_DOCS` | `3` | Guidance snippets retrieved per finding |
| `AI_MAX_FINDINGS_PER_SCAN` | `6` | Findings triaged per scan |
| `AI_TEMPERATURE` | `0.1` | Sampling temperature |

The scanner works fully with AI disabled. Analyses are advisory and never change
the scanner severity.

## Continuous monitoring

| Variable | Default | Meaning |
| --- | --- | --- |
| `MONITORING_ENABLED` | `true` | Start the in-process scheduler |
| `MONITORING_POLL_SECONDS` | `60` | How often the scheduler looks for due runs |
| `MONITORING_MAX_SCHEDULES` | `50` | Maximum number of schedules |

## Reports

| Variable | Default | Meaning |
| --- | --- | --- |
| `REPORT_AUTHOR` | `Cybersecurity Student Project` | Name on the report cover |
| `REPORT_ORGANISATION` | `University Cybersecurity Lab` | Organisation on the report cover |

## Checking the effective values

`GET /api/settings` returns the non-secret settings the running process is using.
Use it when a change to `.env` appears to have no effect — the process may not
have been restarted, or a container may be reading a different file.
