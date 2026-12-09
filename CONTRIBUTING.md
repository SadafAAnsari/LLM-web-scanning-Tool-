# Contributing to SENTINELAI

Thanks for taking the time to contribute. This document covers everything you need to run the
project locally, change it safely, and get a pull request merged.

## Ground rules

SENTINELAI is a **passive, non-destructive** scanner. Contributions must not:

- add exploitation, brute force, credential stuffing, fuzzing at scale or denial-of-service code;
- weaken the authorisation attestation, the scope guard, SSRF protection or the redirect checks;
- contact any host during the test suite — every network call must be mocked;
- add telemetry, analytics or third-party calls that leak target data.

## Development setup

### Docker (recommended)

```powershell
.\scripts\start-lab.ps1        # Windows
./scripts/docker-up.sh         # macOS / Linux
```

The UI is at <http://127.0.0.1:8080>, the API at <http://127.0.0.1:8000>.

### Native

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
pip install -r backend\requirements-dev.txt   # adds ruff for linting

cd frontend
npm ci
npm run build
```

## Running the checks

```powershell
# Backend — 547 tests, no network access
.\.venv\Scripts\python.exe -m pytest backend\tests -o addopts="" -q

# Backend lint (pyflakes, import order, pycodestyle)
.\.venv\Scripts\python.exe -m ruff check backend

# Frontend — type-check and build
cd frontend
npm run build
```

Both must pass before you open a pull request. CI runs the same commands.

## Making a change

1. Open an issue first for anything larger than a bug fix, so we can agree on the approach.
2. Branch from `main`: `git switch -c fix/scope-guard-redirects`.
3. Keep commits small and focused. Write the message in the imperative mood:
   `Fix redirect check for protocol-relative URLs`.
4. Add or update tests. A bug fix without a regression test will be asked to add one.
5. Update the docs when behaviour changes — `README.md`, `docs/INSTALLATION.md` or
   `docs/DELIVERY_REPORT.md` as appropriate.

## Pull request checklist

- [ ] Tests pass locally (`pytest` and `npm run build`)
- [ ] New behaviour is covered by a test
- [ ] No real host is contacted by the test suite
- [ ] No secrets, `.env` files, databases or generated reports are committed
- [ ] Documentation updated
- [ ] The change stays within the passive-scanning rules above

## Reporting bugs

Open an issue with the bug report template. For setup and usage questions, see
[SUPPORT.md](SUPPORT.md). For security issues, follow [SECURITY.md](SECURITY.md)
instead — do not open a public issue.

## Code style

- Python: 4 spaces, type hints on public functions, docstrings on modules and services; run
  `python -m ruff check backend` before committing
- TypeScript/React: 2 spaces, functional components, explicit prop types
- Markdown/YAML: 2 spaces, one sentence per line is welcome in long paragraphs
- No formatter is enforced; match the file you are editing
