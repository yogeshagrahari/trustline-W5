# TrustLine WS5 Local Starter

This is a fresh local scaffold for WS5. It is not connected to a GitHub
repository and does not modify the official TrustLine repository or WS4's root
Makefile.

## Prerequisites

- Docker Engine and Docker Compose plugin for container startup
- Python 3.11 (the project's required runtime)
- A local `control-plane/.env` copied from `control-plane/.env.example`
- The shared Docker network `trustline-lab` (normally created by WS4's lab setup)

## Start PostgreSQL 16 + the Control Plane

From this folder:

```bash
cp control-plane/.env.example control-plane/.env
# Edit control-plane/.env and replace both local-only placeholder secrets.
docker network inspect trustline-lab >/dev/null 2>&1 || docker network create trustline-lab
docker compose --env-file control-plane/.env -f control-plane/docker-compose.yml up -d --build
```

The Control Plane container waits for PostgreSQL to become healthy, runs
`alembic upgrade head`, and then starts Uvicorn. Its health check calls the
protected `/health` endpoint, which checks database readiness. Stop the stack:

```bash
docker compose --env-file control-plane/.env -f control-plane/docker-compose.yml down
```

The network creation command is a local fallback. In the integrated repository,
WS4 owns creation and orchestration of `trustline-lab` and the root Makefile.

## Run database migrations manually

From `control-plane/`, with the environment variables from `.env` loaded into
the shell:

```bash
alembic current
alembic upgrade head
```

Do not run `alembic downgrade` against a database containing data you need.

## Run the API locally

With the PostgreSQL service running, from `control-plane/`:

```bash
python3.11 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
set -a
. ./.env
set +a
alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Interactive API documentation is available at `http://127.0.0.1:8000/docs`.
All API endpoints require `Authorization: Bearer $TRUSTLINE_API_TOKEN`.

## Integrated Security Dashboard

The React security dashboard is included under `control-plane/dashboard/` and
is now part of the existing Compose stack. The example environment allows
`http://localhost:3000` to call the protected FastAPI service on port `8000`.

After configuring `control-plane/.env`, start the stack with the existing
Compose command above and open `http://localhost:3000`. Use **Connect API** in
the dashboard and enter the same `TRUSTLINE_API_TOKEN` configured for the API.
For frontend development without Docker:

```bash
cd control-plane/dashboard
cp .env.example .env
npm install
npm run dev
```

See `docs/ws5/PHASE11_DASHBOARD_GUIDE.md` for endpoint mapping, CORS settings,
R5 graph response handling and the dashboard's contract limitations.

## Send Phase 3 mock events

In a second terminal, from `control-plane/` with the same local token:

```bash
export TRUSTLINE_API_URL="http://127.0.0.1:8000"
export TRUSTLINE_API_TOKEN="replace-with-a-fake-local-lab-token"
python -m mock_events.generator --send --include-invalid --new-ids
```

Expected: ten valid event requests return HTTP 202; the invalid finding
returns HTTP 422. Run `python -m mock_events.generator --validate-only` to
validate fixtures without starting the API.

## Run automated tests

From `control-plane/`:

```bash
python -m pytest -q
```

Repository tests use SQLite as a fast test adapter. Runtime configuration and
Compose use PostgreSQL 16. A real PostgreSQL 16/Docker run is still required on
the TrustLine lab machine before integration sign-off.

## API endpoints

- `POST /api/v1/events`
- `GET /api/v1/findings?severity=&artifact=&source=`
- `GET /api/v1/artifacts/{digest}`
- `GET /api/v1/packages/{purl}`
- `GET /api/v1/graph/blast-radius?component={purl}` (Tier 2 R5; HTTP 200 when Neo4j is enabled, otherwise HTTP 503)
- `GET /api/v1/metrics/summary`
- `GET /health`

## Current limitations

- PostgreSQL persistence, normalized detail tables and Alembic migrations are
  implemented. Normal runtime requests use the SQLAlchemy repository by default;
  in-memory storage is explicitly test-only. The complete schema and commands
  are in `control-plane/PHASE5_DATABASE_GUIDE.md`.
- The query endpoints currently aggregate through the original event envelopes;
  optimized SQL query plans can be added after measured integration data exists.
- Non-finding event examples are illustrative until producer teams confirm their
  exact type-specific payload contracts.
- Artifact evidence indicators show receipt of SBOM, signature and provenance
  events; they are not independent cryptographic verification.
- Phase 7 local HTTP integration evidence is available in
  `docs/ws5/evidence/phase7-integration-report.md`. It uses SQLite as a
  temporary integration database; it is not a real PostgreSQL 16 run.
- Tier 2 R5 adds an opt-in Neo4j 5 projection under the Compose `r5` profile.
  See `docs/ws5/PHASE9_R5_GUIDE.md`; real Neo4j/Docker verification remains pending.
- `make up-ws5` / `make down-ws5` need integration by WS4 in the root Makefile.
- Docker startup, Python 3.11 and real PostgreSQL 16 execution must be verified
  in the target lab environment.

## Phase 8 – Security and testing

Run backend security and regression tests from `control-plane/`:

```bash
python -m pytest -q
```

Phase 8 adds authentication/CORS/security-header checks, replay/idempotency tests, SQL-injection-like input tests, database outage sanitization, transaction rollback checks, and static Dockerfile/Compose hardening checks. The security guide and evidence are under `docs/ws5/PHASE8_SECURITY_GUIDE.md` and `docs/ws5/evidence/`. Docker and PostgreSQL 16 runtime verification still need to be run in the actual TrustLine lab.

## Phase 10 documentation and readiness

The WS5 documentation set, architecture/data-flow diagrams, technical report,
viva workbook and final readiness matrix are under `docs/ws5/`:

- `docs/ws5/PHASE10_ARCHITECTURE.md`
- `docs/ws5/PHASE10_TECHNICAL_REPORT.md`
- `docs/ws5/PHASE10_VIVA_WORKBOOK.md`
- `docs/ws5/PHASE10_FINAL_READINESS.md`

Latest recorded local verification: 84 backend tests passed,
all ten mock event fixtures validated, Python compile checks passed, and both
OpenAPI and Compose YAML parsed. Docker, Python 3.11, PostgreSQL 16, live Neo4j
5 and producer-workstream integration remain pending as described in the final
readiness checklist.
