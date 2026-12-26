# Phase 5 – PostgreSQL persistence guide

## Purpose

Phase 4 used an in-memory repository. Phase 5 replaces the running application's default store with a PostgreSQL 16 repository. The public REST endpoints and the shared Section 5.5/5.6 JSON contracts remain unchanged.

## Database libraries

- **SQLAlchemy** maps Python classes to relational tables and provides parameterized database operations.
- **Psycopg 3** is the PostgreSQL driver used by SQLAlchemy.
- **Alembic** tracks and applies versioned schema migrations.

These are supporting Python libraries for the guide's fixed PostgreSQL technology, not additional services or ports.

## Tables and purposes

| Table | Purpose |
|---|---|
| `security_events` | Stores every original common event envelope, including its complete JSON payload. `event_id` is the UUID v4 primary key and prevents duplicate processing. |
| `security_findings` | Stores normalized common-finding columns for filtering and reporting. One finding row references its source event. |
| `vulnerabilities` | Stores unique CVE identifiers. |
| `finding_vulnerabilities` | Join table for the many-to-many relationship between findings and CVEs. |
| `artifacts` | One row per image/artifact digest, with first/last-seen timestamps. |
| `packages` | One row per package URL (PURL). |
| `commits` | One row per observed commit SHA, with its repository where supplied. |
| `build_events` | Normalized build run ID, commit, image digest, gate result and stage timings. |
| `package_decisions` | Allow/quarantine/block decision details associated with a PURL. |
| `sbom_publications` | SBOM format, component count and SBOM digest associated with an artifact. |
| `attestations` | Attestation type and digest associated with an artifact. |
| `artifact_signatures` | Signer identity and signature digest associated with an artifact. This records an event; it does not cryptographically verify the signature. |
| `policy_decisions` | Admission outcome, workload, allowed flag and reason. |
| `runtime_alerts` | Normalized runtime alert metadata, severity, workload and ground-truth ID. |
| `response_actions` | Response action name, target package/artifact, status and result. |
| `attack_runs` | Attack simulation ID, name, status, outcome and ground-truth ID. |

The `security_events.payload` JSON column intentionally preserves producer-supplied fields not represented by the normalized columns. The schema only extracts fields that are present in the current synthetic fixtures or common finding contract; non-finding payloads remain extensible until their owners confirm their detailed contracts.

## Relationships

- Every normalized event-detail row has a one-to-one foreign-key relationship to `security_events`.
- Findings may reference a package, artifact and commit.
- A finding may reference multiple CVEs through `finding_vulnerabilities`.
- Build records may reference commits and artifacts.
- SBOM publications, attestations, signatures and policy decisions may reference artifacts.
- Package decisions and response actions may reference packages.
- Events retain their generic `subject_type` and `subject_id`; this preserves the shared envelope even when the subject is a build or commit without a dedicated entity relationship yet.

## Important implementation concepts

### Primary key and foreign key

A primary key uniquely identifies a row. A foreign key requires a referenced row to exist, preventing orphaned detail records.

### Transaction

An event envelope and its normalized detail rows are committed in one database transaction. If any insert fails, the transaction rolls back so the event is not half-saved.

### Idempotency

`security_events.event_id` is unique. A duplicate event ID is acknowledged as a duplicate and does not create another normalized record.

### Connection pool

SQLAlchemy reuses a bounded set of database connections instead of creating a new TCP connection for every request. `pool_pre_ping` checks stale connections before reuse.

### UTC timestamps

All contract timestamps are validated as UTC before persistence. Database columns use timezone-aware timestamps. Returned event timestamps are serialized as ISO 8601 UTC with a trailing `Z`.

## Local setup (Python 3.11 required by the project)

From `control-plane/`:

```bash
cp .env.example .env
# Edit .env and set fake local-lab values for POSTGRES_PASSWORD and TRUSTLINE_API_TOKEN.
python3.11 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
```

Start PostgreSQL and the API through the Compose file:

```bash
docker network inspect trustline-lab >/dev/null 2>&1 || docker network create trustline-lab
docker compose --env-file .env up -d --build
```

The container startup command executes the migration before launching Uvicorn:

```bash
alembic upgrade head
```

For manual local migration commands, load the same `.env` values into the shell first, and run them from this directory:

```bash
alembic current
alembic upgrade head
alembic downgrade -1   # Only for a deliberate rollback in a disposable lab database.
```

## Tests

```bash
pytest -q
```

The automated repository tests use SQLite through SQLAlchemy to validate table creation, foreign keys, event persistence, deduplication, normalized event details and repository recreation. SQLite is only a test adapter; the application configuration and Compose service use PostgreSQL 16. Before sign-off, run the Compose stack with PostgreSQL 16 and save the actual startup, migration and API logs under `docs/ws5/evidence/`.

## Troubleshooting

- **`ModuleNotFoundError: psycopg`**: install `requirements.txt` in the active Python 3.11 virtual environment.
- **Connection refused**: ensure the PostgreSQL container is healthy and use `POSTGRES_HOST=localhost` for host commands or `postgres` inside Compose.
- **Authentication failed**: ensure `POSTGRES_USER`, `POSTGRES_PASSWORD` and `POSTGRES_DB` match the values used to initialize the PostgreSQL volume. Changing values after first initialization may require recreating the disposable local volume.
- **Migration missing**: run `alembic current` and `alembic upgrade head` from `control-plane/` with environment variables loaded.
- **HTTP 503 database temporarily unavailable**: inspect PostgreSQL container health and migration logs. The API intentionally does not expose connection strings or driver internals in responses.

## Current limitations

- This Phase 5 iteration stores all event envelope types and normalizes the major WS5 domain event categories. Detailed non-finding producer payload schemas still need confirmation from WS2, WS3, WS4 and WS6.
- The existing query endpoints still aggregate from the preserved event envelopes, not from optimized joined SQL query plans. Database indexes are present for the main event and finding filters; query optimization can follow with measured data.
- No real PostgreSQL 16 or Docker execution was available in the implementation environment. The migration and repository were tested with SQLite; PostgreSQL execution must be verified on the TrustLine lab machine.
- Neo4j blast-radius analysis remains a Tier 2 feature.
