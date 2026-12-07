# 0002 — SQLite by default, portable SQLAlchemy models

## Status

Accepted.

## Context

The application stores scans, findings, analyses, remediation advice, discovered
resources, monitoring schedules and an audit trail. It must run on a student
laptop with no database server, while leaving a path to PostgreSQL for a larger
deployment.

## Decision

- Use **SQLite** as the default and only required database.
- Define the schema with SQLAlchemy 2.x ORM models using portable types only.
- Create the schema on startup and record a `schema_version`.
- Allow `DATABASE_URL` to point at PostgreSQL once a driver is installed.

## Consequences

- A fresh clone runs with no external service.
- WAL mode improves concurrent reads and writes on SQLite.
- Schema changes are applied by recreating the database during development; the
  project does not yet ship migrations. Alembic can be added later without
  changing the models.
- PostgreSQL-specific features are avoided, so some queries may be less
  optimised than a hand-written PostgreSQL schema.

## Alternatives rejected

- **PostgreSQL only.** Adds an install step and a service dependency for no
  benefit to the target user.
- **A document database.** The reporting and comparison queries are naturally
  relational.
- **Raw SQL.** Harder to keep portable and to test with temporary databases.
