# How a scan works

A scan has one wall-clock budget (55 seconds by default). The pipeline spends it
in a fixed order and completes with whatever it collected when the budget runs
out.

## Stages

1. **Validate scope.** Re-resolve the target, check host, port and path, and
   re-check custom DNS answers.
2. **Python configuration checks.** Inspect security headers, cookie attributes,
   transport scheme, disclosure headers, cache directives, error responses and a
   scoped CORS observation.
3. **Passive reconnaissance.** Map same-origin links, forms, scripts and API
   paths, and fingerprint technologies. Disabled in the test environment.
4. **ZAP passive scan** (passive mode only). Bounded spider crawl, wait for the
   passive queue, then read alerts.
5. **Normalise and de-duplicate.** Convert both sources to one finding model and
   drop duplicates.
6. **Persist.** Store findings, discovered resources and a summary.
7. **AI triage.** Optional and advisory; runs in the background by default.
8. **Finalise.** Mark the scan completed with progress, stage and warnings.

## Modes

| Mode | ZAP | Python checks | Use when |
| --- | --- | --- | --- |
| `passive` | Required | Yes | The full experience, including crawl coverage |
| `checks_only` | Not used | Yes | ZAP is unavailable, or you want a fast configuration review |

In `passive` mode, if ZAP cannot be reached the scan fails with a clear message
and stores no findings for that attempt. Use `checks_only` or start ZAP.

## Depth

`standard` and `deep` share the same time budget. The deep profile spends it on
a wider crawl, same-origin JavaScript bundle analysis, a short curated path list
and a CORS observation. Everything remains a plain `GET` inside the authorised
scope. There is no wordlist brute force and no active attack.

## De-duplication

Findings are de-duplicated by a stable hash over the rule, endpoint, parameter
and a normalised evidence key. The same issue seen on many pages is stored once
with the endpoint that best represents it. This keeps the report readable and
the counts honest.

## Partial results

The budget is a feature, not a failure. When it is reached:

- the scan still completes and stores what it has;
- a warning explains what was skipped or cut short;
- the report labels the result as partial where relevant.

The scanner never fills a gap with a guess. A missing check is reported as not
observed, not as passed.

## What is stored

- The scan row: target, mode, depth, timestamps, progress, status, warnings and
  the scanner configuration snapshot.
- Findings: original source, rule, evidence, description, remediation and
  severity. Human review is stored separately.
- Discovered resources: endpoints, forms, scripts, parameters and whether each
  was individually tested.
- AI analyses and remediation advice, in their own tables.
- An audit entry for scope-sensitive actions.

## What is not stored

- Developer source snippets sent to the remediation assistant.
- Credentials, cookies or tokens from the target.
- Full response bodies; evidence is a bounded excerpt.

See [REPORTING.md](REPORTING.md) for what appears in the report and
[SECURITY_MODEL.md](SECURITY_MODEL.md) for the controls that bound a scan.
