# WS5 – Control Plane and Security Intelligence

## Scope

WS5 owns `/control-plane` and `/research/r5-blast-radius`. It receives TrustLine
security events, validates their shared envelope, persists accepted events,
exposes authenticated query APIs, and optionally projects supported supply-chain
relationships into Neo4j. WS4 owns the root Makefile and shared lab orchestration.

## Fixed interfaces

- API service: `control-plane`, port `8000`
- PostgreSQL: `postgres`, port `5432`
- Optional Neo4j service: `neo4j`, ports `7474` and `7687` under the `r5` profile
- Shared Docker network: `trustline-lab`
- API authentication: `Authorization: Bearer <TRUSTLINE_API_TOKEN>`
- API specification: `control-plane/openapi.yaml`

## Phase status

- **Phase 2 – Skeleton:** FastAPI application, protected health endpoint,
  initial OpenAPI contract, environment example, Dockerfile and Compose
  skeleton created.
- **Phase 3 – Mock events:** ten synthetic envelope fixtures (one per event
  type), an invalid finding fixture, reusable validator and local-only HTTP
  sender created.
- **Phase 4 – Backend API:** common event ingestion, Bearer authentication,
  finding validation, duplicate event-ID handling, findings/artifact/package
  queries, summary metrics and health check implemented.
- **Phase 5 – PostgreSQL:** SQLAlchemy persistence, PostgreSQL 16 configuration,
  normalized event detail tables, unique event IDs, foreign keys, indexes,
  database readiness checks and Alembic migrations implemented. Fast automated
  repository tests use SQLite; live PostgreSQL 16/Docker verification remains
  pending in the target lab environment.
- **Phase 7 – Integration:** the runtime defaults to the SQLAlchemy-backed
  repository rather than the in-memory test adapter. Database readiness is
  checked by `/health`, and database errors return a generic HTTP 503. The mock
  generator was exercised against a local FastAPI process with a SQLite-backed
  integration database; ten valid events and one invalid event produced the
  expected HTTP responses. Producer-team live integration and PostgreSQL 16 /
  Docker verification remain pending.
- **Phase 9 – Tier 2 R5:** Neo4j 5 graph projection, parameterized Cypher,
  authenticated blast-radius API, deterministic sample graph data, UTC package-
  usage CLI and PostgreSQL-to-Neo4j replay utility implemented. Automated tests
  use a fake driver; actual Neo4j 5 / Docker startup remains pending on the lab
  machine.

## Phase 4 API behavior

- `POST /api/v1/events`: valid events receive HTTP 202; schema-invalid events
  receive HTTP 422. Repeated `event_id` values also receive HTTP 202 and are
  marked `duplicate: true`, without creating a second database record.
- `GET /api/v1/findings`: supports the official `severity`, `artifact` and
  `source` filters.
- `GET /api/v1/artifacts/{digest}`: aggregates associated events, findings,
  evidence-presence signals, policy decisions, runtime alerts and known workload
  names. WS5 does not cryptographically verify signatures or attestations in
  Phase 4.
- `GET /api/v1/packages/{purl}`: aggregates package findings and decision
  records. URL-encode reserved characters in a PURL when necessary.
- `GET /api/v1/metrics/summary`: returns event-type and security counts derived
  from accepted events. Time-window rates are not calculated because the shared
  guide does not define a reporting window.
  `verified_artifacts` is only an evidence-presence indicator (SBOM event,
  signature event and SLSA provenance event received), not independent
  cryptographic verification.
- `GET /api/v1/graph/blast-radius?component={purl}`: event-derived R5 graph
  query. It returns HTTP 200 when Neo4j is enabled and reachable, 503 when R5 is
  disabled/unavailable, and 422 for a non-versioned PURL.
- `GET /health`: authenticated readiness check. It returns HTTP 200 only when
  PostgreSQL answers a readiness query; database unavailability returns HTTP 503.

All API routes require the configured Bearer token. If `TRUSTLINE_API_TOKEN` is
absent, authenticated routes return HTTP 503 rather than running without
authentication. Validation responses avoid echoing the submitted event body.
CORS is disabled by default; configure `CORS_ALLOWED_ORIGINS` explicitly only
when a browser-based external API consumer requires cross-origin access.

## Local testing

From `control-plane/` with the project virtual environment active:

```bash
python -m pytest -q
python -m mock_events.generator --validate-only
```

Start the local API (requires PostgreSQL running and a fake lab token):

```bash
cp .env.example .env
# Edit .env with fake local-lab values, then:
set -a
. ./.env
set +a
alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In another terminal, send all ten valid fixtures and the deliberately invalid
finding:

```bash
export TRUSTLINE_API_URL="http://127.0.0.1:8000"
export TRUSTLINE_API_TOKEN="replace-with-a-fake-local-lab-token"
python -m mock_events.generator --send --include-invalid --new-ids
```

Expected HTTP outcomes: ten valid event posts return 202; the invalid finding
returns 422. Automated test output and the recorded local HTTP integration
output are saved in `docs/ws5/evidence/`.

## Phase 5 database details

See `control-plane/PHASE5_DATABASE_GUIDE.md` for the normalized table inventory,
relationships, migration commands and troubleshooting guide. The running app
uses the PostgreSQL repository by default; the in-memory repository remains an
isolated test adapter.

## Remaining limitations

- Live PostgreSQL 16 and Docker execution have not been verified in this build
  environment.
- The query endpoints currently materialize original event envelopes and
  perform aggregation in Python; optimize after integration data and query
  profiles exist.
- Non-finding payload examples are illustrative; obtain producer-confirmed
  samples before defining stricter event-type-specific validation.
- Docker execution under Python 3.11 and startup through WS4's root Makefile
  must be verified in the target lab environment.
- Neo4j blast-radius logic is Tier 2; live Neo4j verification remains pending.

## Phase 7 – Integration and verification

See `PHASE7_INTEGRATION_GUIDE.md` for the local mock-producer-to-API-to-database-
to-query validation, commands and remaining integration limitations. The exact
run evidence is recorded in `evidence/phase7-integration-report.md`.

## Phase 8 – Security and testing

See `PHASE8_SECURITY_GUIDE.md` for authentication, CORS policy, security
headers, replay/idempotency tests, input handling, database error sanitization
and container hardening. Phase 8 evidence is stored in `evidence/`.

## Phase 9 – R5 Knowledge Graph

See `PHASE9_R5_GUIDE.md` and `research/r5-blast-radius/README.md` for the graph
model, sample event data, Cypher queries, commands, recovery flow and
event-to-graph relationship limitations. The Neo4j container is an optional
Compose profile so Tier 1 can still start independently. The current R5
automated tests use a fake Neo4j driver; live Bolt/Cypher execution remains a
lab verification task.

## Phase 10 – Final Documentation and Viva

- `PHASE10_ARCHITECTURE.md` – architecture and data-flow diagrams
- `PHASE10_TECHNICAL_REPORT.md` – WS5 technical report
- `PHASE10_VIVA_WORKBOOK.md` – viva workbook and 4-minute demo script
- `PHASE10_FINAL_READINESS.md` – final readiness checklist
- `evidence/phase10-verification.txt` – recorded verification evidence

## Phase 11 – Integrated Security Dashboard

The redesigned React dashboard is integrated at `control-plane/dashboard/` and
runs as part of `control-plane/docker-compose.yml` on local port `3000`. It
consumes the existing protected WS5 health, metrics, findings, artifact,
package and R5 graph endpoints; no duplicate backend router or new public API
contract was introduced. See `PHASE11_DASHBOARD_GUIDE.md` for startup, CORS,
API mapping, R5 response normalization, and verification commands.
