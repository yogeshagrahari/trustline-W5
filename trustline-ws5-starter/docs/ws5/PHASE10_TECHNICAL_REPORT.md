# WS5 Technical Report – Control Plane and Security Intelligence

**Project:** TrustLine – Secure Software Supply Chain & DevSecOps Platform  
**Group:** 05  
**Workstream:** WS5  
**Report status:** Local implementation report; not a claim of complete cross-workstream or production deployment sign-off.

## 1. Purpose

WS5 is the central event-collection and API layer of TrustLine. The other workstreams report security detections and supply-chain evidence to a common Control Plane. WS5 authenticates and validates those event envelopes, retains the original producer information, stores normalized event details, and exposes authenticated query APIs for other services and consumers. The Tier 2 R5 research feature projects supported supply-chain relationships into Neo4j to answer package compromise impact questions.

The implementation follows the official shared API, event, finding, service-name, port and ownership contracts. WS5 owns `/control-plane` and `/research/r5-blast-radius`; WS4 retains ownership of the root `Makefile` and shared orchestration.

## 2. Design

### Backend and API

The backend uses Python 3.11 as its declared runtime and FastAPI for REST APIs. Pydantic models validate the common event envelope. Finding payloads are validated against the Section 5.5 finding structure. Other event payloads are preserved because the shared guide does not specify every producer-specific field for all event types. Strict event-specific validation must wait for confirmation from the owning producer teams.

All API calls require `Authorization: Bearer <TRUSTLINE_API_TOKEN>`. The ingestion endpoint returns HTTP 202 for accepted or duplicate event IDs and HTTP 422 for invalid data. Missing/incorrect request credentials return HTTP 401. If the server token is not configured, the service fails closed. Database and optional graph dependency outages are returned as sanitized HTTP 503 responses.

The seven shared routes are:

1. `POST /api/v1/events`
2. `GET /api/v1/findings`
3. `GET /api/v1/artifacts/{digest}`
4. `GET /api/v1/packages/{purl}`
5. `GET /api/v1/graph/blast-radius?component={purl}` (Tier 2 R5)
6. `GET /api/v1/metrics/summary`
7. `GET /health`

### Persistence

PostgreSQL 16 is the declared runtime database. SQLAlchemy maps the event store and normalized detail tables; Alembic manages versioned migrations. `security_events` stores the complete original envelope. Detail tables represent findings, vulnerabilities, packages, artifacts, commits, builds, package decisions, SBOM publications, attestations, signatures, policy decisions, runtime alerts, response actions and attack runs. UUID event IDs are unique to support idempotent ingestion. Database tests use SQLite as a fast adapter; that is not evidence of live PostgreSQL 16 compatibility.

### Mock event generator

`control-plane/mock_events/` contains a sample envelope for each of the ten event types, an intentionally invalid finding fixture and a sender. The generator can validate fixtures without making network requests, or send valid/invalid fixtures to the local API. Non-finding event payload examples are illustrative until confirmed by producer workstreams.

### R5 knowledge graph

Neo4j 5 is optional and disabled by default. The graph is a projection of the PostgreSQL event history, not the primary event store. It links package versions, builds, commits, artifacts and workloads only when the incoming events provide the relevant identifiers. Cypher uses parameters and idempotent `MERGE` operations. A replay utility can rebuild graph projections from persisted events. A policy-allowed workload is distinguished from a runtime-observed workload. SBOM component count alone is not treated as component membership evidence.

## 3. How it was built

The workspace was developed incrementally: project skeleton and OpenAPI contract; synthetic event fixtures; authenticated FastAPI ingestion and query routes; SQLAlchemy models and Alembic migration; integration corrections to use the PostgreSQL repository by default; security-focused tests and hardened container configuration; and finally the optional Neo4j R5 projection, CLI utilities and Cypher query reference.

The root repository URL was not available. Work was therefore performed in a local starter workspace. No GitHub branch, pull request, reviewer approval or cross-workstream producer integration is claimed. WS4's root Makefile was not modified.

## 4. Tests and results

Verification executed in the available environment on 23 December 2026:

| Check | Result | Context |
|---|---:|---|
| Backend automated tests | 84 passed | Python 3.13.5; SQLite test adapter; fake Neo4j driver |
| Mock fixtures | 10 valid event types accepted by local validator; invalid finding rejected | Validation-only run; no HTTP request in this command |
| Python compilation | Passed | `compileall` over app, tests, mock events and migrations |
| OpenAPI YAML | Passed | Parsed and verified exactly seven shared paths |
| Docker Compose YAML | Passed | YAML syntax and static profile checks |
| Neo4j R5 tests | Included in 84 backend tests | Fake driver; no live Bolt connection |

Phase 7 records a local HTTP integration test of the actual FastAPI process with ten valid fixtures and one invalid fixture using a migrated SQLite test database. That report is not a PostgreSQL 16 integration run.

## 5. Limitations and outstanding verification

- The available interpreter is Python 3.13.5; the declared project runtime is Python 3.11. Python 3.11 execution is outstanding.
- Docker CLI is not available in the current environment. PostgreSQL 16 container startup, Neo4j 5 startup, image build, health checks, network behavior and clean-machine Compose startup remain unverified.
- Real payload samples and event-specific contract details must be confirmed by WS1, WS2, WS3, WS4 and WS6. The current non-finding fixtures are examples, not a replacement shared contract.
- Actual cross-workstream event delivery and end-to-end integration have not been performed because the shared repository and producer services are unavailable in this local-only workspace.
- The root `Makefile` and `make up-ws5` / `make down-ws5` integration are owned by WS4 and remain pending coordination.
- Neo4j uses a fake driver in automated tests; real Cypher execution and R5 latency have not been verified against a live Neo4j 5 server.
- Gitleaks, live container scanning, request-size limits, rate limiting, structured log redaction and remote TLS deployment checks remain outstanding.

## 6. Future work

The next steps are to run the project on Python 3.11, start PostgreSQL 16 and Neo4j 5 with Docker, apply migrations, and smoke-test all seven APIs. Producer teams should provide confirmed event samples, then each producer integration should be tested with real lab events and `ground_truth_id` values. WS4 should integrate the WS5 Compose file and Make targets into the root orchestration. Security follow-up should include Gitleaks, image scanning, request-size policy agreement, rate limiting, structured logging review and transport security. Finally, record real Git commits/PRs, clean-machine results, screenshots/logs and the individual contribution report.
