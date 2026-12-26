# WS5 Attack Surface

## Trust boundaries

- Workstream producers send untrusted JSON over the lab network.
- API clients authenticate with the shared Bearer token.
- The API writes to PostgreSQL 16 using the configured service account and
  SQLAlchemy connection pool.

## Threats and planned controls

| Threat | Planned control |
|---|---|
| Unauthenticated event submission | Bearer-token authentication |
| Malformed event payload | Pydantic envelope/finding validation; safe 422 response |
| Oversized event payload / resource exhaustion | Request-size limit and rate limiting are not yet implemented; keep the API on the isolated lab network and track these as hardening work |
| Duplicate event delivery | Unique event ID and database uniqueness constraint |
| SQL injection | Parameterized database queries/ORM-safe operations |
| Secret leakage | Environment-based configuration; `.env` excluded from Git |
| Sensitive details in errors/logs | Generic external errors and redacted structured logs |
| Mock sender accidentally targets a real service | Sender restricts destinations to local lab hostnames; synthetic fixtures only |
| Cross-origin abuse | Explicit CORS allowlist; disabled by default |
| Compromised container process | Non-root application user and minimal container image |

## Phase 4 and Phase 5 implementation status

Implemented and tested:

- Bearer-token checks cover every business API route and `/health`.
- Pydantic validates the event envelope and common finding payload.
- Validation errors do not echo submitted event values; authentication is checked before invalid-body details are returned.
- Event IDs are deduplicated by the PostgreSQL primary key and transaction logic; same-ID modified replays do not overwrite the original event.
- CORS is disabled by default; explicitly configured origins are enforced and wildcard origins are rejected.
- Responses include `nosniff`, frame-denial, no-referrer and no-store headers.
- The API container is configured read-only, non-root, with all Linux capabilities dropped, no-new-privileges, a bounded PID count and a restricted writable `/tmp`.
- SQL-injection-like strings are covered by ORM persistence and API filter tests; SQLAlchemy ORM uses bound parameters rather than interpolated user SQL.
- Database write transactions are tested to roll back both the envelope and normalized rows on a relational constraint failure.
- The mock sender only targets allowed local lab hostnames.
- CORS allows only explicitly configured origins and is disabled by default.
- The API container runs as a non-root user.

Phase 5 database controls implemented:

- Primary keys and foreign keys protect entity relationships.
- SQLAlchemy bound parameters are used for database access.
- Alembic manages versioned schema migrations.
- Event writes and normalized detail rows run in one transaction.
- PostgreSQL connection pre-ping and a bounded pool improve stale-connection handling.
- Database failures return a generic HTTP 503 response without returning connection details.

Still pending:

- Request-body size limits and rate limiting.
- Structured log redaction and operational monitoring validation.
- Live PostgreSQL 16 + Docker run in the target lab environment (security settings have static checks only).
- TLS termination and HSTS for any deployment beyond the isolated local lab.

SQLite is used only for fast automated repository tests; it is not the target
runtime database. Test outputs are saved under `docs/ws5/evidence/`.

## Phase 8 – security test pass

Phase 8 adds automated regression checks for authentication on all contracted API routes, missing server-token fail-closed behavior, auth-before-validation ordering, CORS allow/deny behavior, security response headers, duplicate-event replay behavior, SQL-injection-like input handling, database-outage error sanitization, transaction rollback, and static container hardening configuration. See `PHASE8_SECURITY_GUIDE.md` and the report in `evidence/phase8-security-test-report.md`.


## Phase 9 – Neo4j R5 graph attack surface

- **Unauthenticated graph queries:** the blast-radius API remains behind the
  same Bearer-token dependency as all other business routes. Neo4j credentials
  are service-to-service environment variables and are never returned by API
  responses.
- **Cypher injection:** all PURLs, digests, dates and event values are supplied
  as driver parameters. User-provided values are never concatenated into query
  strings; PURLs are parsed and validated before querying.
- **Direct database exposure:** the Compose `r5` profile binds Neo4j Browser
  and Bolt ports to loopback only (`127.0.0.1:7474` and `127.0.0.1:7687`).
  The container is reachable by service name only from `trustline-lab` for API
  traffic. Do not expose these ports on a public interface.
- **Credential risk:** `NEO4J_PASSWORD` is a local-lab secret. Keep it in the
  untracked `control-plane/.env`; use a different strong value from the example
  before enabling R5.
- **Graph poisoning / false relationships:** only event fields supported by
  the guide are projected. Package-version-to-artifact edges require a finding
  with both `component` and `artifact`; build-to-image edges require a
  `build_completed` image digest; runtime workload edges require a
  `runtime_alert` artifact and workload. The graph response labels its results
  event-derived and explicitly distinguishes policy-allowed from runtime-
  observed workloads.
- **Replay and duplicate delivery:** graph writes use `MERGE` with stable event
  identities. PostgreSQL remains the primary event log; `rebuild_graph.py`
  safely replays it after graph recovery.
- **Availability:** Neo4j is optional and disabled by default. When enabled, a
  graph outage after PostgreSQL persistence returns HTTP 503 and asks the producer
  to retry the same event ID. The current implementation has no durable graph
  projection outbox or automatic retry queue; replay is an operator action.
- **Data leakage:** sample graph fixtures use synthetic package names, digests,
  commit IDs and workload names only. Do not send real credentials or personal
  data in event payloads.

A real Neo4j 5 / Docker runtime security review remains pending on the target lab
machine; the Phase 9 automated tests use a fake driver.
