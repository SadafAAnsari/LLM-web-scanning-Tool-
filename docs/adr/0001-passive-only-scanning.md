# 0001 — Passive, non-destructive scanning only

## Status

Accepted.

## Context

The project is a student portfolio piece and a practical learning tool. It is
used against a bundled deliberately-vulnerable lab and, optionally, against
websites the operator owns or has written permission to test. A scanner that
sends attack payloads would create real risk if misconfigured, and would make the
authorisation story much harder to defend.

## Decision

SENTINELAI performs only passive checks:

- a bounded spider crawl;
- ZAP passive rules over the resulting traffic;
- deterministic HTTP configuration checks (headers, cookies, TLS scheme,
  disclosure, caching, error handling, CORS).

No active scan endpoint is called. No exploitation, brute force, credential
stuffing, fuzzing at scale or denial-of-service code is included.

## Consequences

- The tool can be run safely against the bundled lab and authorised targets.
- Some classes of vulnerability cannot be confirmed and are reported as
  observations, not exploits.
- The report must be explicit that absence of an alert is not proof of security.
- Contributions that add active behaviour are rejected by policy.

## Alternatives rejected

- **Full active scanning with ZAP's active rules.** Too risky for the intended
  users and impossible to bound honestly inside the time budget.
- **Exploit verification for "proof".** Turns a reporting tool into an attack
  tool and creates legal and ethical hazards.
