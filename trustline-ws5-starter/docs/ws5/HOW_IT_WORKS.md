# How WS5 Works

WS5 is the central collection point for TrustLine security information. Other
workstreams send events using one shared JSON envelope. The API first checks the
Bearer token so that only callers with the lab token can use the service. It
then validates the event envelope. Finding events use the common finding
format; other event payloads are preserved until their producer teams confirm
their exact fields.

The running application uses a PostgreSQL-backed SQLAlchemy repository by
default. The thread-safe in-memory repository is available only when explicitly
injected by isolated tests. The event envelope is stored in `security_events`,
and typed
detail rows normalize findings, CVEs, builds, package decisions, SBOMs,
attestations, signatures, policy decisions, runtime alerts, response actions and
attack runs. A single transaction writes the event and its detail rows. A
repeated `event_id` is acknowledged with `duplicate: true` and is not inserted
again. Alembic applies the versioned database schema.

The query endpoints list findings, assemble artifact and package information,
and return counts for security and validation reporting. Artifact evidence
counts show whether WS5 received SBOM, signature and SLSA provenance events;
they do not prove that WS5 performed cryptographic verification. The health endpoint reports readiness by checking that PostgreSQL can answer a query; if the database is unavailable, it returns HTTP 503. When Tier 2 R5 is enabled, the event is also projected into Neo4j with idempotent `MERGE` statements. The blast-radius endpoint returns event-derived artifact, build and workload relationships. If graph projection fails after PostgreSQL persistence, ingestion returns HTTP 503 so the producer can retry the same event ID after recovery.

In Tier 2, Neo4j connects commits, packages, package versions, builds, images
and workloads to calculate the event-derived blast radius of a compromised
component. Package-to-artifact membership requires a common finding containing
both a package PURL and image digest; SBOM component counts alone are not enough.

## How to run and test

From `control-plane/` in the Python 3.11 project environment:

```bash
python -m pytest -q
python -m mock_events.generator --validate-only
```

Start PostgreSQL through Compose first. Then load `.env`, migrate the schema,
and launch the API:

```bash
set -a
. ./.env
set +a
alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In another terminal, send the valid fixtures and the deliberately invalid
finding:

```bash
export TRUSTLINE_API_URL="http://127.0.0.1:8000"
export TRUSTLINE_API_TOKEN="replace-with-a-fake-local-lab-token"
python -m mock_events.generator --send --include-invalid --new-ids
```

The valid events should each return HTTP 202. The invalid finding should return
HTTP 422. Query routes require the same Bearer token.

## Phase 7 integration status

The application now lazily selects SQLAlchemy storage for normal runtime
requests. `/health` checks database readiness and database errors return a safe
503. A local HTTP integration run sent all ten fixtures through the actual
FastAPI process using a temporary SQLite integration database; this validates
the application flow, but is not a PostgreSQL 16/Docker test. See
`evidence/phase7-integration-report.md`.


## Phase 9 – R5 graph

Neo4j is optional and runs with `docker compose --profile r5`. See
`PHASE9_R5_GUIDE.md` for the graph schema, sample loader, blast-radius API,
package usage by UTC date, and PostgreSQL event replay utility.
