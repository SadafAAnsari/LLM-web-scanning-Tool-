# 0005 — One scan at a time with an in-process scheduler

## Status

Accepted.

## Context

The scanner is a single-operator tool. Running many scans concurrently would
multiply resource use, make the time budget unpredictable, and complicate the
audit trail. Monitoring schedules need to run scans without bypassing the normal
validation path.

## Decision

- The API refuses to start a second scan while one is `queued` or `running`
  (HTTP 409).
- Scans run in a bounded thread pool; AI triage has its own single-worker
  executor so a slow model does not block the scan state.
- Monitoring is an in-process scheduler thread that wakes on a configured
  interval, finds due schedules, and starts scans through the same
  `ScanService` used by the API.
- If a scheduled run is due while another scan is active, it is retried on the
  next tick rather than queued twice.
- Only one schedule is triggered per tick.

## Consequences

- Resource use is predictable and the audit trail is linear.
- A long scan delays scheduled runs; this is visible in `next_run_at` and the
  schedule history.
- The scheduler is not a distributed job system. Running multiple API replicas
  against one database is not supported.

## Alternatives rejected

- **A queue and multiple workers.** More moving parts than the target user needs.
- **Celery/Redis.** Adds infrastructure for a single-user local tool.
- **Letting the scheduler bypass validation.** Would weaken scope and
  authorisation guarantees.
