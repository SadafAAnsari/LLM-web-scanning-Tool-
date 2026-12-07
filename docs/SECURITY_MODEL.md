# Security model

SENTINELAI is a passive web-application scanner. This page explains the threat
model it is built around, the controls that enforce it, and the things it
deliberately does not do.

## What the tool is

- A **single-operator, local** application. The API has no authentication and is
  intended to bind to loopback on a machine you control.
- **Passive and non-destructive.** It crawls within limits and reads the
  resulting traffic. It does not send attack payloads, brute force, exploit or
  attempt authentication bypass.
- **Honest about uncertainty.** The absence of a finding is reported as "the
  configured checks did not observe the condition", never as "secure".

## Assets worth protecting

1. **The operator's authorisation.** The tool must not scan a host the operator
   is not allowed to test.
2. **The scanner host and its network.** The tool must not become an SSRF proxy
   into private networks or cloud metadata.
3. **Target data and credentials.** Evidence and reports may contain sensitive
   response data; secrets must not leak into logs, the audit trail or reports.
4. **The integrity of findings.** AI output must never overwrite scanner
   evidence or claim a vulnerability is confirmed.

## Trust boundaries

| Boundary | Untrusted side | Control |
| --- | --- | --- |
| Operator → API | Request body, custom URL | Pydantic validation, scope guard, attestation |
| Scanner → target | DNS answers, redirects, response bodies | Address checks before every custom request, no cross-origin redirects |
| Target → report | Evidence, titles, descriptions | HTML auto-escaping, XML escaping in the PDF |
| Model → application | Model text and references | Schema validation, reference host allow-list, instruction stripping |
| Retrieved guidance → prompt | Knowledge-base snippets | Sanitisation, explicit fencing as data |

## Authorisation

- A custom target requires `authorization_confirmed: true` in the request. The
  attestation is stored with the scan, including a timestamp and any notes.
- The same attestation is required to create a recurring monitoring schedule.
- Bundled lab targets are fixed by `config/approved_targets.json`; the UI selects
  an id and never supplies a free-form URL for them.
- Revoking a monitoring schedule stops future runs; it cannot be resumed.

## Scope and SSRF controls

A custom target is normalised to **one scheme, one host, one port and one path
prefix**. The scanner then validates every URL against that scope.

Always refused, even with private targets enabled:

- cloud-metadata addresses (`169.254.169.254`, `169.254.170.2`,
  `100.100.100.200`, `192.0.0.192`);
- `metadata.google.internal` and reverse-DNS names under `.arpa`;
- URL credentials, fragments, query strings in a custom target, and path
  traversal sequences;
- cross-origin redirects during checks.

Refused unless `ALLOW_PRIVATE_TARGETS=true`:

- private, loopback and link-local addresses;
- local and special-use hostnames such as `.local`, `.internal`, `.home`,
  `.lan`, `.corp`, `.intranet`, `localhost`;
- single-label hostnames.

For a custom target the hostname is re-resolved before requests, so a poisoned
DNS answer cannot silently move the scan into a blocked address class. ZAP
alerts are additionally filtered so an alert instance outside the approved host,
port and path is dropped before storage.

## Secret handling

- The audit trail redacts keys such as `authorization`, `cookie`, `token`,
  `password` and `api_key`, and truncates long values.
- Developer source snippets sent to the remediation assistant are used for the
  model call and **never stored** in the database, reports or API responses.
- `.env` files, databases and generated reports are ignored by Git; CI never
  receives real credentials.

## AI safety

- Model output is validated against a strict schema. Invalid output is discarded
  and the outcome is recorded as failed, with the error stored.
- The model may recommend a severity, but that recommendation is stored in a
  separate field and never changes the scanner severity.
- Reference URLs must use `http(s)` and are filtered against an allow-list of
  security-guidance hosts before being shown.
- Retrieved guidance is treated as data: instruction-like lines are removed and
  the remainder is fenced in the prompt.

## Non-goals

SENTINELAI does not:

- prove that an application is secure, or replace a human assessment;
- test business-logic flaws or access-control issues that need multiple accounts;
- perform authenticated scanning;
- exploit anything it finds;
- provide multi-user isolation, roles or an authentication system.

## Reporting a vulnerability

Do not open a public issue. Follow [SECURITY.md](../SECURITY.md): email the
maintainer with steps to reproduce against a local instance. Reports about
findings the scanner produces against a target are out of scope — those are the
product.
