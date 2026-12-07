# Continuous monitoring

Monitoring turns a one-off scan into a schedule. A schedule is an explicit,
authorised record; it never bypasses the scope, DNS or attestation checks that a
manual scan performs.

## Creating a schedule

```json
{
  "label": "Nightly Juice Shop",
  "target_id": "juice-shop",
  "frequency": "daily",
  "mode": "checks_only",
  "authorization_confirmed": true,
  "authorization_notes": "Lab maintenance window"
}
```

- `label` is a human name (1–200 characters).
- `target_id` is a bundled id or `custom`.
- `target_url` is required for `custom`.
- `frequency` is `daily`, `weekly`, `monthly` or `manual`.
- `authorization_confirmed` must be `true`, exactly as for a manual scan.
- `mode` is `passive` or `checks_only`.

The number of schedules is capped by `MONITORING_MAX_SCHEDULES` (default 50).

## Frequencies

| Frequency | Next run |
| --- | --- |
| `daily` | 1 day after the run |
| `weekly` | 7 days after the run |
| `monthly` | 30 days after the run |
| `manual` | No automatic run; use “run now” |

## Statuses

| Status | Meaning |
| --- | --- |
| `active` | Eligible to run when due |
| `paused` | Kept, but not run; resuming recomputes the next run |
| `revoked` | Permanently stopped; cannot be resumed or edited |

Deleting a schedule removes it. Revoking preserves history and is the safer
choice when you want an audit trail.

## How the scheduler runs

- A background thread wakes every `MONITORING_POLL_SECONDS` (default 60).
- It selects active schedules whose `next_run_at` is due.
- If a scan is already queued or running, the tick does nothing; the schedule is
  retried on the next tick rather than queued twice.
- At most one schedule is triggered per tick.
- The scan is created through the normal `ScanService`, so validation,
  authorisation, scope and audit all apply.

`run now` starts an active schedule immediately and returns the new scan id, or
`null` when another scan is active.

## History and comparison

`GET /api/monitoring/{id}/history` returns recent runs with their scan ids and
any error. `GET /api/scans/{id}/compare` compares a scan with the previous scan
of the same target:

- **new** — present now, absent before;
- **resolved** — present before, absent now;
- **persistent** — present in both;
- **severity changes** — same identity, different severity.

Findings are matched by source, rule, endpoint and parameter, not by the
evidence-bearing de-duplication hash, so small response changes do not look like
new findings. The comparison also reports a posture delta.

## Errors

A failed scheduled run records `last_error` on the schedule and an audit entry.
Common causes are a target that no longer resolves, a private address that is no
longer allowed, or ZAP being unavailable in `passive` mode. The next run is still
scheduled.

## Limits

The scheduler is in-process and intended for a single backend instance. Running
multiple API replicas against one database is not supported. See
[ADR 0005](adr/0005-one-scan-at-a-time.md).
