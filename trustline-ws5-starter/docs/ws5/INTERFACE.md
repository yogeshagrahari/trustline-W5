# WS5 Interface

## Network services

| Service | Docker service name | Port |
|---|---|---:|
| FastAPI Control Plane | `control-plane` | 8000 |
| PostgreSQL | `postgres` | 5432 |
| Neo4j (Tier 2) | `neo4j` | 7474, 7687 |

All services use the shared `trustline-lab` Docker network. WS4 owns the root
Makefile and shared lab network orchestration.

## Authentication

All Control Plane API calls use `Authorization: Bearer <TRUSTLINE_API_TOKEN>`.
If the token is missing from service configuration, the API returns HTTP 503;
missing or incorrect request credentials return HTTP 401.

## Event ingestion contract

`POST /api/v1/events` accepts one Section 5.6 event envelope. The finding event
payload must match Section 5.5. Other event payload objects are preserved and
only checked for the common severity vocabulary when they include `severity`;
their producer-specific schemas are not fully defined in the guide.

- HTTP 202: valid event accepted.
- HTTP 202 with `duplicate: true`: an `event_id` already exists; no second
  record is created.
- HTTP 422: event or request body does not match the contract.
- HTTP 503: authentication is not configured, PostgreSQL is unavailable, or R5 graph projection is unavailable while `NEO4J_ENABLED=true`.

Accepted events are persisted through SQLAlchemy into PostgreSQL 16. The
`security_events` table preserves each complete original envelope and typed
detail tables normalize findings, CVEs, builds, decisions, evidence, alerts,
responses and attack runs. Alembic applies the schema. When R5 is enabled, a
Neo4j projection is also built from the event log; PostgreSQL remains primary. Duplicate `event_id`
values are idempotently acknowledged without a second insert.

The in-memory repository remains available only as a test adapter. Live
PostgreSQL 16 verification is pending on the target lab machine.

## Query endpoints

- `GET /api/v1/findings?severity=&artifact=&source=`
- `GET /api/v1/artifacts/{digest}`
- `GET /api/v1/packages/{purl}`
- `GET /api/v1/graph/blast-radius?component={purl}` (R5; HTTP 200 when enabled, 503 when disabled/unavailable)
- `GET /api/v1/metrics/summary`
- `GET /health`

The PURL path segment may contain reserved characters; URL-encode it when
calling `/api/v1/packages/{purl}`. Artifact and package lookups return HTTP 404
when no related events have been received.

Artifact evidence fields indicate that related SBOM, signature and provenance
events were received. The artifact response also lists workload names present in
related policy/runtime payloads. These fields do not mean WS5 has independently
verified a cryptographic signature or attestation.

The summary metrics include counts by event type. Time-window event rates are
not calculated because the shared guide does not specify a reporting window.

## Mock event generator

The folder `control-plane/mock_events/examples/` contains one synthetic example
for each of the ten event types listed in Section 5.6, plus an invalid finding
fixture. Non-finding payload examples are illustrative until confirmed by the
producer workstreams.

Run from `control-plane/`:

```bash
python -m mock_events.generator --validate-only
```

With the API running and a fake local lab token configured:

```bash
export TRUSTLINE_API_URL="http://127.0.0.1:8000"
export TRUSTLINE_API_TOKEN="replace-with-a-fake-local-lab-token"
python -m mock_events.generator --send --include-invalid --new-ids
```

Expected: ten valid event posts return HTTP 202; the invalid finding returns
HTTP 422. The sender restricts destination hosts to the local lab.

## Phase 5 persistence note

The running service is configured for PostgreSQL. The health endpoint checks database readiness and returns HTTP 503 when the database cannot answer. Repository tests use SQLite as a fast test adapter, not as the runtime database.

## R5 graph operation

Neo4j is optional and disabled by default. Set `NEO4J_ENABLED=true` and a fake
lab `NEO4J_PASSWORD`, then start the Compose `r5` profile. The official
`/api/v1/graph/blast-radius?component={purl}` endpoint returns event-derived
artifact, build and workload relationships. A policy-allowed workload is
reported separately from a workload observed at runtime.

Use `research/r5-blast-radius/app/query_package_usage.py` for package/build
usage by UTC date; no additional shared API endpoint has been added. See
`PHASE9_R5_GUIDE.md` for exact commands and recovery instructions.
