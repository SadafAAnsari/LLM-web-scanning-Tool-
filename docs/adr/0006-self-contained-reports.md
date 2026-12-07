# 0006 — Self-contained HTML and PDF reports

## Status

Accepted.

## Context

A scan's value is the report a human reads. It must be shareable, printable,
archivable and safe to open, without requiring the application or its assets.
The report contains untrusted scanner evidence, so rendering must not execute
it.

## Decision

- Generate the **HTML report** with Jinja2 and auto-escaping enabled for `.html`
  and `.j2` templates.
- Generate the **PDF report** with ReportLab, XML-escaping every untrusted value
  and dropping characters the base-14 fonts cannot show.
- Build both from the same `build_report_context`, so the two documents agree.
- State the passive methodology, the scope and its limitations in every report.
- Say explicitly that no findings is **not** proof of security.
- Archive a copy under `REPORTS_DIR`, but return the rendered document even if
  archiving fails.
- Never embed remote images or scripts; the documents are self-contained.

## Consequences

- Reports can be opened offline and attached to an email.
- Escaping is a security control and is covered by tests for both formats.
- The PDF is a mirror, not a pixel-perfect copy of the HTML; long tables may
  paginate differently.
- Report wording changes must be made in the context builder so both formats
  stay consistent.

## Alternatives rejected

- **Client-side PDF generation.** Duplicates the layout logic and makes escaping
  harder to reason about.
- **A hosted report service.** Adds a data-sharing and availability dependency.
- **Screenshots of the dashboard.** Not accessible, searchable or printable.
