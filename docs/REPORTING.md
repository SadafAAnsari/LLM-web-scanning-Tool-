# Reports

Every completed scan can produce an HTML report and a PDF report. Both are built
from the same context, so they agree on facts and wording.

- `GET /api/scans/{id}/report/html` — inline by default, `?download=true` attaches
- `GET /api/scans/{id}/report/pdf` — attaches by default, `?download=false` inlines

A copy is archived under `REPORTS_DIR` as `scan-<short-id>-report.html` and
`.pdf`. If the directory is read-only, the download still works; only the
archived copy is skipped and a warning is logged.

## Sections

1. **Scope, authorisation and methodology.** The target, the attestation (when
   present), the passive method and the limitations.
2. **Executive summary.** Counts by severity, the posture score and a plain
   statement of what the scan did and did not establish.
3. **Attack surface and technology fingerprinting.** Resources, endpoints,
   forms, parameters, API paths and technologies discovered.
4. **Detailed findings.** One block per finding: severity, source, rule,
   category, confidence, OWASP mapping, endpoint, evidence, description,
   remediation, human notes, and any advisory AI text.
5. **References and appendix.** Standards references and the recorded scanner
   configuration.

## Severity

Scanner severity is the rating recorded by the source that produced the finding.
It is an initial triage label, not a confirmed risk rating. A human can mark a
finding `confirmed`, `false_positive`, `accepted_risk` or leave it `unreviewed`;
that status is shown separately and never rewrites the scanner severity.

The five levels are `Critical`, `High`, `Medium`, `Low` and `Informational`.
Unknown source values are normalised to `Informational`.

## Posture score

The score is a communication aid, not a certification:

```
score = clamp(100 - Σ count(severity) × weight, 0, 100)
weights = Critical 20, High 10, Medium 4, Low 1, Informational 0.25
```

A score of 100 means the configured passive checks recorded no findings. It does
**not** mean the application is secure.

## OWASP mapping

Each finding is mapped to an OWASP Top 10 2021 category with a keyword heuristic
over its category, title, rule id and description. The mapping is guidance, not
an authoritative classification. Unmatched findings are labelled
`Unmapped (manual triage required)`.

## AI text

AI analyses and remediation proposals are clearly labelled. They are advisory,
may be wrong, and never change the scanner severity or the finding itself. If the
model was unavailable or returned invalid output, the report says so instead of
inventing text.

## When there are no findings

The report states, in both the summary and the findings section, that the absence
of findings is not proof of security. It means the configured passive checks did
not observe the conditions they look for in the traffic that was crawled.

## Escaping

Target data is untrusted. The HTML template auto-escapes values; the PDF escapes
XML metacharacters and drops characters the base-14 fonts cannot render. Hostile
evidence such as `<script>` is displayed as text, never executed.
