# Pull request

## What changed

<!-- One or two sentences. Link the issue: "Closes #12". -->

## Why

<!-- The problem this solves. Skip if the title says it all. -->

## How it was tested

- [ ] `pytest backend/tests -o addopts="" -q` — all 540 tests pass
- [ ] `cd frontend && npm run build` — type-check and Vite build pass
- [ ] Manually exercised the changed path (describe below)

<!-- Describe the manual check, e.g. "ran a standard scan against Juice Shop, 6 findings". -->

## Checklist

- [ ] The change is passive and non-destructive
- [ ] Scope guard, attestation and SSRF protections are untouched or strengthened
- [ ] No real host is contacted by the test suite
- [ ] No `.env`, database, report or secret is included
- [ ] Docs updated when behaviour changed
- [ ] Commits are focused and use imperative messages

## Screenshots

<!-- For UI changes. Before/after if relevant. -->
