# 0004 — AI is advisory and stored separately

## Status

Accepted.

## Context

A local language model can explain a finding and propose a fix in plain
language. It can also hallucinate, invent evidence or recommend an unsafe
change. The product's credibility depends on never presenting model output as a
verified vulnerability or as a change that was applied.

## Decision

- AI runs as an **optional, local-only** layer (Ollama by default).
- All model output is validated against a strict Pydantic schema before storage.
- AI analyses and remediation advice live in their own tables, linked to a
  finding but never merged into the scanner fields.
- The model's severity recommendation is a separate field. It never overwrites
  the scanner severity.
- References must be `http(s)` and are filtered against an allow-list of
  security-guidance hosts.
- Failures are recorded as `failed`, `unavailable` or `disabled` with an error,
  never replaced with invented text.
- Developer code snippets are used for the model call and never stored.

## Consequences

- The scanner and the report work identically when AI is off.
- The UI and report must clearly label AI text as advisory.
- Prompt construction treats evidence and retrieved guidance as untrusted data.
- Synchronous triage can be slow; asynchronous triage is the default so it never
  keeps a scan in the `running` state.

## Alternatives rejected

- **A hosted model API.** Sends target evidence to a third party and adds a
  credential and privacy problem.
- **Letting the model set severity.** Makes the report unstable and unverifiable.
- **Storing raw model output as the finding.** Blurs evidence and interpretation.
