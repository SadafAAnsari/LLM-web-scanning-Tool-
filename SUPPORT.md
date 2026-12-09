# Support

SENTINELAI is a single-maintainer project. Before opening an issue, check the
documentation — most setup and runtime questions are answered there.

## Where to go

| Need | Where |
| --- | --- |
| Install, run, verify | [docs/INSTALLATION.md](docs/INSTALLATION.md) |
| A setting or default | [docs/CONFIGURATION.md](docs/CONFIGURATION.md) |
| A scan behaves unexpectedly | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |
| Understand the API | [docs/API.md](docs/API.md) |
| Report a bug or request a feature | Open an issue with the matching template |
| Report a security problem | Follow [SECURITY.md](SECURITY.md) — do not open a public issue |

## What to include in an issue

- The version: `git rev-parse --short HEAD`
- How you run the stack: Docker (`scripts/start-lab.ps1`) or native
- The exact command or UI path, and what you expected instead
- Redacted logs from `docker compose logs api` or the native console

Never paste `.env` contents, API keys, cookies or full response bodies from a
target. Replace them with obvious placeholders.

## Scope of support

The project supports the bundled Juice Shop lab and websites you own or have
written permission to test. It does not provide help scanning third-party sites,
and it cannot confirm whether a finding is exploitable — that requires a human
assessment.
