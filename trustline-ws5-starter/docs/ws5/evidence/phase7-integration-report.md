# WS5 Phase 7 – Integration Test Report

**Date:** 23 December 2026  
**Scope:** Mock fixtures → FastAPI → SQLAlchemy repository → migration-created database → query APIs.

## Integration correction found during audit

The Phase 5 SQLAlchemy repository existed, but `app/main.py` still assigned an
`InMemoryEventStore` during application initialization. That meant normal
runtime dependencies found the in-memory store and never initialized the
PostgreSQL repository.

Phase 7 removed that unconditional assignment. Normal runtime requests now
lazily create `SQLAlchemyEventStore` through `get_event_store()`. Automated tests
continue to inject an in-memory or test-database repository explicitly.

The same audit fixed two existing failures:

- `/health` now calls the repository health check and returns HTTP 503 when the
  database cannot answer.
- `DatabaseUnavailableError` now maps to a generic HTTP 503 response without
  exposing connection strings or driver details.

A regression test verifies that a normal runtime request selects
`SQLAlchemyEventStore`, not `InMemoryEventStore`.

## Executed checks

| Check | Actual result |
|---|---|
| Backend automated tests (`python -m pytest -q`) | **44 passed** |
| Mock fixture validation | 10 valid event types; invalid finding rejected |
| OpenAPI YAML parse | Passed |
| Docker Compose YAML parse | Passed |
| Alembic upgrade on SQLite test database | Passed |
| Alembic current | `fb18d9122bd4 (head)` |
| Alembic metadata drift check | `No new upgrade operations detected` |
| Local FastAPI HTTP integration | 11/11 HTTP checks passed |
| Metrics after ingestion | 10 events, 1 finding |
| Findings query | 1 high-severity finding returned |
| Artifact query | HTTP 200 |
| Package query | HTTP 200 |

## Local HTTP integration details

A temporary SQLite database was created using the project's Alembic migration,
then the actual Uvicorn/FastAPI process was started with the production default
repository selection. The mock event generator sent the ten valid fixture
messages and the invalid fixture to `POST /api/v1/events`.

Expected and observed outcomes:

- Ten valid event envelopes: HTTP 202 each.
- Invalid finding envelope: HTTP 422.
- Authenticated `/health`: HTTP 200.
- `/api/v1/metrics/summary`: 10 total events and 1 finding.
- `/api/v1/findings?severity=high`: 1 result.
- Artifact lookup using the finding fixture digest: HTTP 200.
- Package lookup using the package-decision fixture PURL: HTTP 200.

All ten valid and one invalid HTTP checks passed.

## Test evidence files

- `phase7-backend-tests.txt`
- `phase7-fixture-validation.txt`
- `phase7-local-http-integration.txt`
- `phase7-alembic-check.txt`
- `phase7-openapi-compose-yaml-check.txt`

## Not verified in this environment

This environment has Python 3.13.5. It does not expose a
Docker CLI or `psql` executable. Therefore:

- PostgreSQL 16 server integration is **not** claimed as passed.
- Docker Compose startup and clean-machine startup are **not** claimed as passed.
- The project's target Python 3.11 Docker image has not been executed here.
- Live event delivery from the other team members' WS1, WS2, WS3, WS4 and WS6
  services is not verified. Non-finding payload examples remain provisional
  until their producer teams confirm the exact fields.
- Neo4j R5 is a Tier 2 feature and remains unimplemented; the blast-radius
  endpoint intentionally returns HTTP 501.

## Outcome

The local application-level integration path has been verified with a migrated
SQLite test database and real HTTP requests against Uvicorn. The production
PostgreSQL 16 / Docker / other-workstream integration sign-off remains open.
