# Phase 4 – FastAPI Backend Walkthrough

This note explains the backend files added for Phase 4. It is intended as a
learning and viva reference; the source code remains the implementation.

## 1. Request lifecycle

1. A caller sends a request to `control-plane:8000` with
   `Authorization: Bearer <TRUSTLINE_API_TOKEN>`.
2. `app/core/security.py` compares the supplied token with the configured token.
   Missing/incorrect credentials receive HTTP 401. If the server has no token
   configured, it returns HTTP 503 instead of accepting unauthenticated calls.
3. For event ingestion, FastAPI validates the JSON body against
   `CommonEventEnvelope` from `app/schemas/contracts.py`. Finding payloads are
   additionally checked against `CommonFinding`.
4. `app/services/event_store.py` stores the accepted event by `event_id`. A
   repeated ID is treated as a duplicate and is not stored a second time.
5. Query routes read the accepted event records and assemble findings,
   artifacts, packages and summary counts.

## 2. Phase 4 files

| File | Purpose | Important concepts |
|---|---|---|
| `app/main.py` | Creates the FastAPI application, CORS policy, temporary repository and route registration. | Application entry point, middleware, exception handler, router. |
| `app/core/config.py` | Reads the API token and allowed browser origins from environment variables. | Environment configuration; no hard-coded secret. |
| `app/core/security.py` | Enforces Bearer authentication. | HTTP Bearer scheme and constant-time token comparison using `hmac.compare_digest`. |
| `app/schemas/contracts.py` | Defines the shared event envelope and finding Pydantic models. | Type validation, UUIDv4, UTC timestamps, exact severity vocabulary. |
| `app/schemas/responses.py` | Defines stable health and ingestion response bodies. | Response models and typed API output. |
| `app/api/v1/dependencies.py` | Supplies the repository attached to the FastAPI application. | Dependency injection. |
| `app/api/v1/events.py` | Validates and accepts incoming events. | HTTP 202, duplicate event ID, 422 validation response. |
| `app/api/v1/findings.py` | Lists findings and applies the three documented filters. | Query parameters and filtering. |
| `app/api/v1/artifacts.py` | Collects event information for an image digest. | Aggregation of findings, evidence events, policy decisions and workloads. |
| `app/api/v1/packages.py` | Collects findings and decisions for a PURL. | PURL matching and URL-encoded path parameters. |
| `app/api/v1/metrics.py` | Calculates summary counts from accepted events. | Counter aggregation; documented evidence-presence limitation. |
| `app/api/v1/graph.py` | Registers the blast-radius API path. | HTTP 501 until Tier 2 Neo4j implementation. |
| `app/services/event_store.py` | Holds events once per UUIDv4 event ID. | Thread lock, deep copy, idempotency. |
| `openapi.yaml` | Publishes the human-maintained API specification. | Shared interface contract. |
| `tests/test_api.py` | Tests ingestion, filtering, artifact/package queries, metrics and authentication. | API integration tests using FastAPI TestClient. |
| `tests/test_request_validation.py` | Checks that malformed input is rejected without echoing submitted values. | Safe error handling. |

## 3. Important technical terms

- **FastAPI router:** a group of related endpoints registered with the main
  application.
- **Pydantic model:** a Python class that checks whether incoming data has the
  expected fields and types.
- **Dependency injection:** FastAPI supplies a shared object (such as the event
  repository) to a route rather than each route creating its own copy.
- **Idempotency:** repeating the same event ID does not create another stored
  record. The API still returns HTTP 202, with `duplicate: true`.
- **Thread-safe:** a lock prevents two local request threads from changing the
  in-memory repository at the same time.
- **Aggregation:** the API combines related events to form a summary response.

## 4. Run the backend locally

Use the project target Python version (Python 3.11) and install dependencies
from `control-plane/`:

```bash
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
export TRUSTLINE_API_TOKEN="replace-with-a-fake-local-lab-token"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Swagger UI is available at `http://127.0.0.1:8000/docs`. All business API
operations and `/health` require the Bearer token.

Send sample events in a second terminal:

```bash
export TRUSTLINE_API_URL="http://127.0.0.1:8000"
export TRUSTLINE_API_TOKEN="replace-with-a-fake-local-lab-token"
python -m mock_events.generator --send --include-invalid --new-ids
```

Run tests:

```bash
python -m pytest -q
```

## 5. Expected results

- Each of the ten valid event types receives HTTP 202.
- The deliberately invalid finding receives HTTP 422.
- Missing/incorrect Bearer credentials receive HTTP 401.
- A missing server-side API token configuration receives HTTP 503.
- Findings, artifact, package and metrics queries return HTTP 200 when sample
  data has been accepted.
- A package/artifact with no matching events returns HTTP 404.
- Blast-radius currently returns HTTP 501 because Neo4j is Tier 2.

## 6. Important limitations before Phase 5

`InMemoryEventStore` is only a development adapter. Records disappear when the
API process restarts; it is not shared across multiple workers or containers.
PostgreSQL persistence, migrations, database uniqueness constraints and safe
handling of database connection failures are Phase 5 work.

The `verified_artifacts` metric currently means the API received an SBOM event,
a signature event and an SLSA provenance event for the digest. It is not a
cryptographic verification result. WS5 Phase 4 does not verify cosign signatures
or attestation signatures.

The project guide does not define a time window for event rates, so the current
metrics endpoint reports counts rather than inventing a rate interval. The
non-finding event example payloads still need confirmation from their producer
workstreams.

The local test run was performed with Python 3.13.5 because Python 3.11 and
Docker are not installed in this execution environment. Repeat tests and
Compose startup in the target Python 3.11/Docker lab before declaring the
containerized deployment complete.

## 7. Common errors and fixes

| Symptom | Likely cause | Action |
|---|---|---|
| HTTP 503 `API authentication is not configured` | Server environment has no `TRUSTLINE_API_TOKEN`. | Set a fake local lab token before starting Uvicorn/Compose. |
| HTTP 401 `Bearer token required` | Authorization header is missing or has the wrong scheme. | Send `Authorization: Bearer <token>`. |
| HTTP 401 `Invalid bearer token` | Client and server tokens differ. | Ensure both terminals use the same local token. |
| HTTP 422 | Event envelope, finding, severity, UUID or timestamp does not match the shared contract. | Inspect the sanitized field-level validation errors. |
| HTTP 404 | No event references the requested digest or PURL. | Ingest a related mock event first; URL-encode a PURL path. |
| HTTP 501 on blast-radius | Expected until Neo4j R5 is implemented. | Defer to Tier 2. |
| Old events disappear | Current Phase 4 repository is in-memory. | Expected until Phase 5 PostgreSQL persistence. |
| Docker command not found | Docker Engine/CLI is unavailable. | Install/start Docker in the target lab environment; do not treat Compose as tested here. |
