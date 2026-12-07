# API reference

SENTINELAI exposes a small JSON API from the FastAPI backend. The browser UI is
a client of the same API, so everything the dashboard can do is available here.

- **Base URL (native):** `http://127.0.0.1:8000`
- **Base URL (Docker):** `http://127.0.0.1:8000`
- **Interactive docs:** `/docs` (Swagger UI) and `/openapi.json`

There is **no authentication layer**. The API is designed for a single operator
on a trusted machine and binds to loopback. Do not expose it to a network you do
not control; the scanner can contact any target you authorise, and the reports
contain assessment data.

## Conventions

- Requests and responses are JSON unless the endpoint returns a report.
- Timestamps are ISO 8601 in UTC.
- Validation errors from Pydantic return **422** with a `detail` array.
- Scope and authorisation refusals return **400** with a human-readable
  `detail` string. They are deliberate refusals, not server faults.
- A missing resource returns **404**.
- Starting a second scan while one is queued or running returns **409**.
- The API never returns a finding, analysis or remediation that was not stored.

## System

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/` | Service identity and a pointer to the health endpoint |
| `GET` | `/api/health` | Database, ZAP and AI availability |
| `GET` | `/api/config` | Targets, scan modes, limits and feature flags |
| `GET` | `/api/dashboard` | Totals, severity mix and recent scans |
| `GET` | `/api/audit` | Recent audit entries (`limit`, `event`) |
| `GET` | `/api/settings` | Effective non-secret settings |

`/api/health` reports availability, not a guarantee. A `zap.available` of
`false` means the passive scan mode cannot run; the `checks_only` mode can.

## Scans

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/scans` | Queue a scan |
| `GET` | `/api/scans` | List scans (`limit`, `offset`, `status`) |
| `GET` | `/api/scans/{id}` | One scan |
| `POST` | `/api/scans/{id}/cancel` | Request cancellation |
| `GET` | `/api/scans/{id}/findings` | Findings for a scan (filtered) |
| `GET` | `/api/scans/{id}/resources` | Discovered attack surface |
| `GET` | `/api/scans/{id}/compare` | Diff against a previous scan (`previous_scan_id`) |
| `POST` | `/api/scans/{id}/analyze` | Queue AI triage for findings |
| `GET` | `/api/scans/{id}/report/html` | HTML report (`download=true` to attach) |
| `GET` | `/api/scans/{id}/report/pdf` | PDF report (`download=false` to inline) |

### Creating a scan

```json
{
  "target_id": "juice-shop",
  "mode": "passive",
  "depth": "standard"
}
```

For a user-supplied website:

```json
{
  "target_id": "custom",
  "target_url": "https://example.com",
  "mode": "checks_only",
  "depth": "standard",
  "authorization_confirmed": true,
  "authorization_notes": "Ticket SEC-42"
}
```

- `target_id` is either an id from `/api/config` or the literal `custom`.
- `target_url` is required for `custom` and ignored otherwise.
- `authorization_confirmed` must be `true` for `custom`.
- `mode` is `passive` (ZAP + Python checks) or `checks_only` (Python checks).
- `depth` is `standard` or `deep`; both stay inside the configured time budget.

The service re-validates the target, resolves the host and rejects private,
loopback, link-local and cloud-metadata addresses unless
`ALLOW_PRIVATE_TARGETS=true`. Only one scan may be active at a time.

### Finding filters

`GET /api/scans/{id}/findings` and `GET /api/findings` accept:

| Parameter | Meaning |
| --- | --- |
| `severity` | Repeatable severity filter (`Critical`, `High`, ...) |
| `category` | Category substring |
| `endpoint` | Endpoint substring |
| `verification` | `unreviewed`, `confirmed`, `false_positive`, `accepted_risk` |
| `source` | `zap` or `python` |
| `ai_status` | AI analysis status |
| `q` | Free-text search in title, rule and endpoint |
| `sort` | `severity`, `created` or `title` |
| `limit`, `offset` | Pagination (`limit` 1–500) |

The response contains `items`, `total` (matching the scan) and `filtered_total`
(after all filters).

## Findings

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/findings` | All findings, filterable |
| `GET` | `/api/findings/filters` | Available filter values |
| `GET` | `/api/findings/{id}` | Finding detail with scan and analysis |
| `PATCH` | `/api/findings/{id}/review` | Record a human decision |
| `GET` | `/api/findings/{id}/analysis` | Stored AI analysis |
| `POST` | `/api/findings/{id}/analysis` | Request AI analysis |
| `GET` | `/api/findings/{id}/remediation` | Stored remediation advice |
| `POST` | `/api/findings/{id}/remediation` | Request remediation advice |
| `GET` | `/api/findings/{id}/resolution` | Deterministic resolution roadmap |

Review bodies use the four human states only:

```json
{ "human_status": "confirmed", "human_notes": "Reproduced manually." }
```

AI analysis and remediation are advisory. They never change the scanner
severity, and a failure returns a status such as `unavailable` or `disabled`
rather than invented text.

## Monitoring

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/monitoring` | List schedules |
| `POST` | `/api/monitoring` | Create a schedule |
| `GET` | `/api/monitoring/{id}` | One schedule |
| `PATCH` | `/api/monitoring/{id}` | Rename or change frequency |
| `POST` | `/api/monitoring/{id}/pause` | Pause |
| `POST` | `/api/monitoring/{id}/resume` | Resume |
| `POST` | `/api/monitoring/{id}/revoke` | Revoke permanently |
| `DELETE` | `/api/monitoring/{id}` | Delete a schedule |
| `POST` | `/api/monitoring/{id}/run` | Run now |
| `GET` | `/api/monitoring/{id}/history` | Recent runs |

Schedules require the same authorisation attestation as a manual scan. A
revoked schedule cannot be resumed or edited. The scheduler runs at most one
scan per tick and retries a due schedule when another scan is active.

## Reports

Reports are generated from stored data only. The HTML report escapes untrusted
evidence; the PDF escapes it for ReportLab. Both state the passive methodology
and its limitations, and both say that the absence of findings is not proof of
security. A copy of each report is archived under `REPORTS_DIR`.

## Errors at a glance

| Status | Typical cause |
| --- | --- |
| `400` | Unapproved target, missing authorisation, private/metadata address |
| `404` | Unknown scan, finding or schedule |
| `409` | A scan is already queued or running; a completed scan cannot be cancelled |
| `422` | Request body or query parameter failed validation |
| `500` | Unexpected failure, e.g. PDF generation |

Error bodies follow FastAPI's shape: `{"detail": "..."}` or, for validation,
`{"detail": [{"loc": [...], "msg": "..."}]}`.
