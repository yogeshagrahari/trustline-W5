# WS5 Phase 7 – Integration and verification guide

## Scope

Phase 7 connects the mock producer, FastAPI routes, SQLAlchemy event repository,
normalized database tables and query APIs. The test suite uses an isolated
SQLite database as a portable integration adapter. The Docker deployment remains
configured for PostgreSQL 16.

The default application runtime must lazily construct `SQLAlchemyEventStore`.
`InMemoryEventStore` is only injected explicitly by isolated API unit tests.

## Run automated checks

From `control-plane/`:

```bash
python -m pytest -q
```

## Run the mock generator against a running local API

Configure the local `.env`, start PostgreSQL and the API using the WS5 Compose
file, then run:

```bash
set -a
. ./.env
set +a
python -m mock_events.generator --send --include-invalid --new-ids
```

Expected: ten valid fixture events receive HTTP 202 and the invalid finding
receives HTTP 422. Re-running with `--new-ids` creates a fresh test batch.

## Query the integrated records

Use the same local Bearer token:

```bash
curl -H "Authorization: Bearer $TRUSTLINE_API_TOKEN" \
  http://localhost:8000/api/v1/metrics/summary

curl -H "Authorization: Bearer $TRUSTLINE_API_TOKEN" \
  'http://localhost:8000/api/v1/findings?severity=high'
```

For artifact and package lookups, use the immutable digest and complete PURL
from the fixtures or the persisted events.

## Evidence and limitations

- Automated API/database integration is run against SQLite in this development
  environment; this does not prove PostgreSQL 16 wire compatibility or Docker
  deployment.
- The Docker Compose deployment uses PostgreSQL 16 and runs Alembic migrations
  before starting FastAPI. Verify it on a machine with Docker and Python 3.11.
- The official event envelope and finding payload are validated. Other event
  payload fields are preserved; producer-specific required fields remain
  provisional until WS2, WS3, WS4 and WS6 provide approved examples.
- The Tier 2 Neo4j blast-radius endpoint is an implemented API backed by the
  optional graph projection; live Neo4j verification remains pending.
- Security evidence indicators mean that publication events were received;
  they do not represent cryptographic verification by WS5.

## Definition of done evidence still required from the team

- Actual WS1, WS2, WS3, WS4 and WS6 producer samples and live event pushes.
- PostgreSQL 16 + Docker Compose clean-machine startup.
- WS1 review of WS5 pull request when repository access is established.
