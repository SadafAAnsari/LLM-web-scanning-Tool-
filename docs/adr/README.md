# Architecture decision records

Short records of decisions that shape SENTINELAI. Each one states the context,
the decision, the consequences and the alternatives that were rejected.

| ADR | Decision |
| --- | --- |
| [0001](0001-passive-only-scanning.md) | Passive, non-destructive scanning only |
| [0002](0002-sqlite-with-portable-models.md) | SQLite by default, portable SQLAlchemy models |
| [0003](0003-deterministic-checks-plus-zap.md) | Deterministic Python checks alongside ZAP |
| [0004](0004-ai-as-an-advisory-layer.md) | AI is advisory and stored separately |
| [0005](0005-one-scan-at-a-time.md) | One scan at a time with an in-process scheduler |
| [0006](0006-self-contained-reports.md) | Self-contained HTML and PDF reports |

To add a record, copy the structure of an existing file and use the next number.
Write for the reader who asks "why is it like this?", not "what does the code
do?" — the code and `PROJECT_ARCHITECTURE.md` answer the second question.
