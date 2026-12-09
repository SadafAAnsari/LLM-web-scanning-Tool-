# Changelog

All notable changes to SENTINELAI are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Security policy, contribution guidelines and a code of conduct
- Issue templates for bug reports and feature requests, plus a pull request template
- Dependabot configuration for pip, npm, Docker and GitHub Actions
- `ruff.toml` plus a CI lint job, so unused imports, undefined names and import order are checked
- Backend tests for the posture score, serialisers, audit trail, availability probes,
  resolution guides, configuration loading, domain constants, monitoring comparisons,
  scan orchestration, AI stores, prompt rendering, schema validation, knowledge-base
  retrieval, the ZAP client, the remaining HTTP endpoints, HTML/PDF report rendering, PDF
  escaping, database bootstrap and application-level headers (186 → 547 tests)

### Fixed

- Remediation requests no longer stall for the SQLite busy timeout; the audit entry is written in
  the request transaction instead of a second connection that waited on the request's write lock
- The schema-version timestamp is written from Python, so `create_all` no longer depends on SQLite's
  `datetime('now')` and works unchanged against PostgreSQL
- Scope checks classify IPv4-mapped IPv6 addresses by the IPv4 address they wrap, and recognise the
  AWS and Google Cloud IPv6 metadata endpoints, so private-target mode cannot be used to reach them
- Audit entries redact vendor-prefixed secret keys (`X-Api-Key`, `X-CSRF-Token`), bearer tokens and
  JWT-like values in free text, and secrets embedded in the recorded target URL
- Finding filters reject unknown verification and AI statuses with `422` instead of silently
  returning an empty list
- Numeric scan, monitoring and AI settings are validated at startup, so a zero timeout or an
  out-of-range temperature fails fast instead of producing a broken scan
- Every API response now carries `X-Content-Type-Options: nosniff` and
  `Referrer-Policy: no-referrer` for direct (non-nginx) access
- Monitoring schedules store the validated display URL (a bundled target ignores a request-supplied
  URL), and a schedule's history is filtered by both target id and URL, so one custom website can no
  longer list scans belonging to another

## [0.2.0] — 2026-12-02

### Added

- **Deep scan profile** — 25 crawl pages, 800 resources, 300 requests, 10 JavaScript bundles and
  14 curated discovery paths inside the same 55-second budget
- CORS probe (`PY-COR-001`) that stays within the authorised scope
- One-command Docker start for Windows (`scripts/start-lab.ps1`) and macOS/Linux
  (`scripts/docker-up.sh`), including `.env` bootstrapping and a `-Reset` switch
- GitHub Actions CI (→backend tests, `tsc --noEmit` + Vite build, Compose validation)
- Container publishing to the GitHub Container Registry with a `compose.ghcr.yaml` overlay

### Changed

- Compose project renamed to `sentinelai`; containers are `sentinelai-app`, `sentinelai-api`,
  `sentinelai-lab` and `sentinelai-zap`
- README quick start now leads with Docker, with the native path moved to §8.2

### Fixed

- `.gitignore` no longer hides `backend/app/reports/`, which broke fresh clones
- `start-lab.ps1`, `stop-lab.ps1` and `start-docker.ps1` survive PowerShell 5.1 native stderr
- `.env` is written without a byte-order mark

## [0.1.0] — 2026-11-18

### Added

- Passive, non-destructive scan pipeline with a hard 55-second budget and partial results
- Mandatory authorisation attestation and a scope guard with DNS-rebinding and SSRF protections
- Deterministic checks for headers, cookies, TLS, disclosure, CORS and technology fingerprinting
- OWASP ZAP baseline integration and bounded attack-surface reconnaissance
- LLM-assisted analysis with schema-validated JSON, a deterministic fallback and no invented evidence
- HTML and PDF reports with automatic PDF download
- Monitoring schedules, audit log and SQLite persistence
- Bundled OWASP Juice Shop lab and a React/TypeScript dashboard

[Unreleased]: https://github.com/SadafAAnsari/LLM-web-scanning-Tool-/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/SadafAAnsari/LLM-web-scanning-Tool-/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/SadafAAnsari/LLM-web-scanning-Tool-/releases/tag/v0.1.0
