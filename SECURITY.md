# Security policy

## Supported versions

SENTINELAI is a student project maintained on `main`. Only the latest commit receives fixes.

| Version | Supported |
| --- | --- |
| `main` (latest) | ✅ |
| Older commits | ❌ |

## What counts as a vulnerability

In scope:

- Bypasses of the authorisation attestation or the scope guard
- SSRF, DNS-rebinding or redirect tricks that let a scan leave its authorised scope
- Leaks of scan data, reports, API keys or the database outside the host
- Authentication or authorisation flaws in the API
- Injection in report generation (HTML/PDF), the frontend or the API
- Denial of service against the scanner itself (not against scanned targets)

Out of scope:

- Findings that SENTINELAI reports about a target — those are the product, not a bug here
- Anything that requires a target you are not authorised to test
- Missing hardening headers on the local development server
- Reports produced by an LLM provider you configured yourself

## Reporting a vulnerability

**Do not open a public issue.**

Email **akhtersadaf341@gmail.com** with:

1. A description of the issue and its impact
2. Steps to reproduce, ideally against a local instance
3. The affected version or commit
4. Any suggested fix

You will get an acknowledgement within **72 hours** and a decision within **7 days**. Please give
90 days before public disclosure, or sooner if a fix ships first.

## Safe harbour

I will not pursue legal action for research that:

- targets your own SENTINELAI instance,
- stays inside the scope you declared, and
- does not exfiltrate other people's data or degrade the service.

## A note on responsible use

SENTINELAI performs **passive, non-destructive** checks and requires an explicit authorisation
attestation for every scan. Never point it at a system you do not own or have written permission
to test.
