# Testing SENTINELAI

This document explains how the test suite is organised, what it guarantees, and
how to add a test that fits the existing patterns.

## Quick start

```powershell
# Backend only
.\.venv\Scripts\python.exe -m pytest backend\tests -o addopts="" -q

# Backend lint
.\.venv\Scripts\python.exe -m ruff check backend

# Backend and frontend, with a clear pass/fail summary
.\scripts\run-tests.ps1 -Frontend
```

`pytest` prints the current number of collected tests; the count is intentionally
not duplicated here so this page cannot go stale. CI runs the same command on
every push and pull request.

To run lint, tests, the frontend build and Compose validation in one step, use
`scripts/verify.ps1`. Pass `-SkipFrontend`, `-SkipCompose` or `-SkipLint` to skip a
stage; the script exits non-zero if any selected stage fails.

## The no-network rule

The suite never contacts a real host. Every DNS lookup, HTTP request, ZAP call and
model call is mocked. This keeps the tests fast and, more importantly, means
running the suite can never scan a system you are not authorised to test.

If a change needs a new external call, add a fake at the boundary (see
`backend/tests/conftest.py`) instead of letting the test reach the network.

## Layout

| File | What it covers |
| --- | --- |
| `test_config.py` | Environment loading, derived paths, target-list parsing |
| `test_constants.py` | Severity/CWE normalisers and domain enums |
| `test_database.py` | Schema creation, persistence, constraints |
| `test_scope_guard.py` | Scope validation, SSRF and redirect protections |
| `test_custom_checks.py` | Deterministic header, cookie, TLS and disclosure checks |
| `test_normalizer.py` | ZAP/Python alert normalisation and de-duplication |
| `test_recon.py` | Bounded attack-surface discovery |
| `test_recon_helpers.py` | URL classification, sensitivity, robots/sitemap and OpenAPI parsing |
| `test_zap_engine.py` | ZAP client errors, pagination and cancellation |
| `test_scan_pipeline.py` | End-to-end scan orchestration with fakes |
| `test_scan_service.py` | Scan validation gates, cancellation and alert filtering |
| `test_ai.py` | Model output validation and reference filtering |
| `test_prompts.py` | Prompt rendering, fencing and truncation |
| `test_ollama_client.py` | Local model client behaviour |
| `test_retrieval.py` | Keyword retrieval, ranking and instruction stripping |
| `test_stores.py` | Analysis/remediation persistence and snippet non-storage |
| `test_schemas.py` | Request/response and model-output validation |
| `test_serializers.py` | ORM-to-schema mapping |
| `test_posture.py` | Posture-score arithmetic |
| `test_monitoring.py` | Schedule rules and finding comparison |
| `test_availability.py` | ZAP/Ollama availability probes |
| `test_audit.py` | Audit-trail redaction and resilience |
| `test_redaction.py` | Secret redaction helpers |
| `test_reports.py` | Report context, HTML escaping and archive paths |
| `test_pdf_report.py` | PDF generation, escaping and archive paths |
| `test_api.py` | HTTP endpoints and their error contracts |
| `test_api_endpoints.py` | Dashboard, audit, settings, resources, comparison, review and monitoring endpoints |
| `test_app.py` | Root payload, defensive headers and CORS |
| `test_sentinel_features.py` | Cross-cutting product features |

## Shared fixtures

`backend/tests/conftest.py` provides:

- `settings` — an isolated `Settings` instance with temporary data/report
  directories and no real ZAP or Ollama endpoint.
- `app` — a FastAPI app built from those settings, with its own SQLite database.
- `client` — a `TestClient` that runs the app's lifespan.
- `knowledge_base` — the shipped knowledge base.
- `make_settings` — build settings with overrides for a specific test.

Use the fixtures rather than constructing services by hand. A test that needs a
schedule or a finding should create it through the service or the ORM inside a
`with app.state.db.session() as session:` block, exactly like the existing tests.

## What a good test looks like

- **One behaviour per test.** The name states the guarantee, e.g.
  `test_a_revoked_schedule_cannot_be_resumed`.
- **Arrange, act, assert.** Keep setup in a small helper at the top of the file.
- **Pin the contract, not the implementation.** Assert observable output, not a
  private call order, unless the call order is the safety property.
- **No sleeps.** Use deterministic fakes; the only timing-sensitive code is the
  scan budget, which is already injected.
- **No secrets in fixtures.** Use obvious placeholders such as `test-zap-key`.

## Coverage expectations

New behaviour needs a test. Bug fixes need a regression test that fails before the
fix. Tests for security controls (scope guard, attestation, SSRF, report escaping,
secret redaction) are mandatory — those are the properties the project promises.

The suite does not enforce a coverage percentage; it enforces the behaviours the
documentation and the reports claim.
