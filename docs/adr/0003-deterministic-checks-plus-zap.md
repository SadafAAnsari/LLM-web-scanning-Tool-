# 0003 — Deterministic Python checks alongside ZAP

## Status

Accepted.

## Context

ZAP is excellent at crawling and passive alerting, but it is an external service
that may be unavailable, slow or version-dependent. The product still needs
useful findings and a report when ZAP is down, and the results must be
reproducible enough to test.

## Decision

Run two sources and normalise both into one finding model:

1. **Deterministic Python checks** for security headers, cookie attributes,
   transport scheme, information-disclosure headers, cache directives, error
   handling and a scoped CORS probe.
2. **ZAP passive alerts** from a bounded spider crawl.

Both are converted to `UnifiedFinding`, de-duplicated by a stable hash, and
stored with their original source and evidence. Python checks run in both scan
modes; ZAP runs only in `passive` mode.

## Consequences

- `checks_only` mode works without ZAP and is fully testable offline.
- ZAP outages degrade the scan instead of failing it (except in `passive` mode,
  where the mode's core source is required and the scan fails with a clear
  message).
- Two normalisers must be maintained and kept in sync with the schema.
- The report can honestly describe which source produced each finding.

## Alternatives rejected

- **ZAP only.** No results without a running container, and weaker testability.
- **Python checks only.** Loses ZAP's crawl coverage and passive rule set.
