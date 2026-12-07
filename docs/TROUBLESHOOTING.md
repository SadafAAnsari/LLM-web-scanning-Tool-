# Troubleshooting

Start with the health endpoint and the logs, then work outwards.

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/health | ConvertTo-Json -Depth 6
docker compose ps
docker compose logs --tail 80 api
```

`/api/health` reports the database, ZAP and AI separately. A failure in one
optional service does not take down the others.

## The UI does not load

- **Docker:** `docker compose ps` should show `sentinelai-app` as healthy and
  `127.0.0.1:8080` should be listening. If the port is taken, stop the other
  process or change the published port in `compose.yaml`.
- **Native:** run `.\scripts\start-frontend.ps1` and open
  <http://127.0.0.1:5173>. The native UI talks to the API on port 8000.
- **Blank page with a console error:** run `cd frontend; npm run build` to see
  the TypeScript error, then `npm ci` if dependencies are missing.

## The API does not start

- **`ZAP_API_KEY is required`:** copy `.env.example` to `.env` and set a value.
  `.\scripts\start-lab.ps1` does this for you.
- **Database is locked:** another process is using the same SQLite file. Stop the
  other instance, or point `DATABASE_URL` at a different file.
- **`ModuleNotFoundError`:** the virtual environment is missing packages. Run
  `.\scripts\setup.ps1` and use `.\.venv\Scripts\python.exe`.

## PowerShell scripts fail immediately

The scripts require PowerShell 5.1 or later. A common cause on 5.1 is native
stderr being treated as terminating; the bundled scripts already account for
this. If a script still fails, run it with the same interpreter explicitly:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start-lab.ps1
```

## `.env` has a stray character at the start

Windows PowerShell's `Set-Content -Encoding UTF8` writes a byte-order mark in
5.1. The setup scripts write `.env` without a BOM. If you edited it by hand, save
it as UTF-8 **without** a BOM, or recreate it from `.env.example`.

## ZAP is unavailable

- `docker compose ps` should show `sentinelai-zap` healthy. ZAP has no published
  port by design; the API reaches it at `http://zap:8080` on the private network.
- Check `ZAP_API_KEY` matches in `.env` and in the ZAP container environment.
- If ZAP is not installed, choose **Configuration checks only** (`checks_only`).
  That mode does not need ZAP and still produces findings and reports.

## AI analysis is unavailable

- This is not a scan failure. Findings, reports and review still work.
- Check `AI_ENABLED=true`, `OLLAMA_BASE_URL`, and that the model named by
  `OLLAMA_MODEL` is pulled.
- A slow model does not block a scan when `AI_TRIAGE_ASYNC=true`; triage
  continues after the scan completes.
- If the model returns invalid JSON, the analysis is recorded as failed rather
  than guessed. Re-run the analysis after fixing the model.

## A custom target is refused

The message names the reason. Common cases:

| Message | Fix |
| --- | --- |
| `full authorisation` | Tick the authorisation confirmation |
| `ALLOW_PRIVATE_TARGETS` | Use a public host, or enable private targets deliberately |
| `metadata` | Cloud metadata addresses are never allowed |
| `single-label hostname` | Enter a public name such as `example.com` |
| `Query strings are not permitted` | Enter an origin and path, not a query |
| `not in the approved target list` | Choose a bundled target or use `custom` |

Custom targets are normalised to one scheme, host, port and path prefix. A scan
cannot wander outside that scope.

## "A scan is already running" (HTTP 409)

Only one scan runs at a time. Wait for it to finish or cancel it from the scan
page. Scheduled monitoring retries on the next tick rather than queueing twice.

## A scan finishes with warnings

Warnings are expected when the time budget is tight or ZAP is slow:

- "spider did not reach 100%" — results are partial but still stored;
- "passive scan did not finish" — alerts collected so far are included;
- "reconnaissance skipped" — the attack-surface section may be empty.

Partial results are labelled as partial. They are never presented as complete.

## Reports are missing

Reports are written to `REPORTS_DIR` (default `reports/`). If the directory is
read-only, the download still works because the rendered document is returned
directly; only the archived copy is skipped. Check the API log for
`Could not archive`.

## Tests fail locally but pass in CI

- Run the exact command CI uses:
  `python -m pytest backend/tests -o addopts="" -q`.
- Make sure no local `.env` is influencing settings; the tests pass
  `_env_file=None` or explicit settings.
- Delete `__pycache__` and `.pytest_cache` if a stale import is suspected.

## Still stuck

Open a bug report with the version (`git rev-parse --short HEAD`), how you run
the stack (Docker or native), the exact command or UI path, and redacted logs.
Security issues go to the address in [SECURITY.md](../SECURITY.md), not the
public issue tracker.
