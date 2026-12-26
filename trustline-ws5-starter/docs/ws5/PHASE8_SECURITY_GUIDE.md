# WS5 Phase 8 – Security and Testing Guide

## Objective

Phase 8 verifies the WS5 API, storage adapter and container
configuration against the project security requirements. All tests use fake
credentials and synthetic local data. They must remain inside the isolated
TrustLine lab.

## Controls implemented and tested

| Area | Control | Verification |
|---|---|---|
| Authentication | Bearer token required on every contracted API route | Missing, incorrect and wrong-scheme tokens return 401 |
| Fail-closed configuration | Missing `TRUSTLINE_API_TOKEN` disables protected API access | Returns 503 without an insecure default |
| Validation | Event envelope and finding payload validated before persistence | Malformed/invalid input returns safe 422 |
| Error disclosure | Validation response does not echo submitted values | Automated response-content assertion |
| Replay/idempotency | Existing `event_id` cannot create a second record or overwrite the first payload | Same-ID modified replay test |
| SQL injection | ORM persistence and exact-value filters treat SQL-like strings as data | SQLite-backed ORM tests and API filter tests |
| Database integrity | Envelope and normalized rows are written in one transaction | Constraint-failure rollback test |
| Database outage | External response hides connection details | Generic HTTP 503 test for read/write failures |
| CORS | Disabled by default; explicit origins only; wildcard `*` configuration rejected | Empty-allowlist denial and wildcard-configuration tests |
| Browser/API headers | `nosniff`, frame denial, no-referrer, no-store and restrictive Permissions Policy | HTTP response header tests |
| Container | Non-root UID, read-only root filesystem, dropped capabilities, no-new-privileges, bounded PID count and restricted `/tmp` | Dockerfile/Compose static checks |
| Build context | `.dockerignore` excludes `.env`, keys and local artifacts | Static check |
| Dependencies | Direct requirements are pinned with `==` | Static check |

## Run the checks

Backend tests, from `control-plane/`:

```bash
python -m pytest -q
```

Mock event contract validation, from `control-plane/`:

```bash
python -m mock_events.generator --validate-only
```

For a target-lab Docker verification, first configure a fake local `.env`,
ensure `trustline-lab` exists, then run:

```bash
docker compose --env-file .env config
docker compose --env-file .env up -d --build
docker compose --env-file .env ps
```

The API container is configured with a read-only root filesystem, all Linux
capabilities dropped, `no-new-privileges`, a bounded PID limit and writable
`/tmp` only. PostgreSQL uses the official PostgreSQL 16 image and persistent
volume. This environment's Docker execution must be verified on the lab host;
static tests do not prove that the kernel/runtime accepts every setting.

## Important limitations

- SQLite is the automated test adapter here. These tests do not substitute for
  a live PostgreSQL 16 integration test.
- Docker Engine is not available in this execution environment, so the image
  build, runtime hardening and clean-machine Compose startup were not executed.
- Python 3.11 is the project's runtime target; the available test interpreter
  in this environment is Python 3.13.5.
- Request-body size limits and rate limiting have not been implemented.
- Structured log redaction and external TLS termination/HSTS are deployment
  tasks. Keep the service on the isolated lab network; remote/browser access
  requires HTTPS at the approved serving layer.
- The shared Bearer token is a simple inter-workstream credential. The guide
  defines this contract; per-producer identities or key rotation automation
  would require a separately approved design.
- Non-finding producer payloads remain permissive because their complete
  type-specific contracts have not yet been supplied by all producer teams.
- The event UUID deduplication prevents repeated delivery of the same ID. It
  does not provide signed event authenticity, a timestamp replay window, or
  protection when a producer sends the same logical event under a new UUID.

## Risk register / follow-up

1. Add an agreed request-size limit after confirming typical event and evidence
   envelope sizes with WS1–WS6.
2. Agree a rate-limit strategy for event ingestion without introducing an
   unapproved service or port.
3. Define structured log fields and secret/PII redaction rules.
4. Run Docker/Compose and PostgreSQL 16 checks on the lab host.
5. Obtain WS1–WS6 confirmed payload examples and strengthen event-type-specific
   validation only after producer agreement.

## Viva concepts

- **Authentication:** verifies who is making an API request.
- **Authorization:** determines what an authenticated identity may do. WS5
  currently has one shared Bearer token, not per-role permissions.
- **CORS:** browser policy controlling which origins may read cross-origin API
  responses. It is not a replacement for authentication.
- **SQL injection:** occurs when untrusted text is interpreted as SQL syntax.
  SQLAlchemy ORM binds values separately from SQL statements.
- **Replay/idempotency:** retrying one event ID does not create a second record.
- **Transaction rollback:** if a normalized insert fails, the original event
  insert is rolled back too.
- **Least privilege:** the API container runs as a non-root user and has no
  Linux capabilities unless a documented need is approved.
