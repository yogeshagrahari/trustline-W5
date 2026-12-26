# WS5 Phase 8 – Security Test Report

**Execution date:** 23 December 2026  
**Workspace:** Local TrustLine WS5 starter  
**Test data:** Synthetic fixtures and fake credentials only

## Result summary

| Test suite / check | Result | Notes |
|---|---:|---|
| Backend automated tests | **63 passed** | Pytest; Python 3.13.5 execution environment |
| Mock event validation | **Passed** | Ten valid event types; invalid finding fixture rejected |
| Python compilation | **Passed** | `app`, `tests`, `mock_events`, `migrations` |
| OpenAPI YAML | **Passed** | Seven contracted endpoint paths found |
| Docker Compose YAML | **Passed** | `postgres` and `control-plane` services; `trustline-lab` network |
| Container hardening static checks | **Passed** | Non-root user, read-only root FS, dropped capabilities, no-new-privileges, PID limit and restricted `/tmp` |
| Secret-file inventory | **Passed** | No `.env`, `.pem` or `.key` files in the project tree |
| Docker image / Compose runtime | **Not run** | Docker CLI unavailable in this environment |
| Live PostgreSQL 16 security/integration | **Not run** | No PostgreSQL service/driver runtime available here |
| Gitleaks scan | **Not run** | Gitleaks executable unavailable; no scanner pass is claimed |

## Covered security cases

1. All contracted API endpoints reject missing Bearer credentials.
2. Missing server-side `TRUSTLINE_API_TOKEN` fails closed with HTTP 503.
3. Invalid body details are not returned to unauthenticated callers.
4. Basic authentication is not accepted in place of Bearer authentication.
5. CORS preflight rejects origins when the allowlist is empty.
6. Wildcard CORS origin configuration is rejected.
7. API success and error responses include the configured hardening headers.
8. Same-ID event replay does not add a second record or overwrite the original payload.
9. SQL-injection-like filter/path strings do not bypass exact-value matching.
10. SQL-injection-like event strings persist as values and do not modify the schema.
11. Database read/write failures return generic external errors without connection strings.
12. A normalized database constraint failure rolls back the source event envelope in the same transaction.
13. Dockerfile/Compose static configuration and secret exclusions are checked.
14. 
## Commands executed

Backend:

```bash
cd control-plane
python -m pytest -q
python -m compileall -q app tests mock_events migrations
python -m mock_events.generator --validate-only
```

The recorded outputs are in adjacent `phase8-*.txt` evidence files.

## Limitations and residual risks

- Python tests ran under Python 3.13.5, while the project runtime is Python 3.11. The Dockerfile declares Python 3.11, but that image was not built here.
- SQLite is the automated repository test adapter. It does not prove PostgreSQL-specific behavior such as JSONB handling, PostgreSQL locks, pool behavior or migrations against PostgreSQL 16.
- Docker Compose hardening was parsed and statically inspected, not exercised by a real Docker daemon.
- Request-size limits and rate limiting are not implemented. Event size requirements must be agreed with WS1–WS6 before imposing a maximum that could reject valid producer data.
- Structured logging and central log redaction remain outstanding. Do not log request bodies, Bearer headers, environment variables or database URLs.
- Remote/shared deployments require TLS termination at the approved serving layer. HSTS is not set by this local HTTP API.
- Event UUID idempotency does not authenticate producer signatures, enforce a timestamp replay window, or detect the same logical event sent with a new UUID.
- Non-finding producer-specific payload schemas remain permissive until WS2, WS3, WS4 and WS6 supply approved contracts.
- The static container checks do not replace a review of the actual host's Docker daemon, kernel, seccomp profile, volumes, network and secrets configuration.

## Assessment

The available local tests demonstrate the implemented API authentication, input-validation behavior, CORS policy, replay idempotency, persistence safety under SQLite, safe error responses and static container settings. **Phase 8 automated checks pass locally.** This is not a production security certification and does not close the live PostgreSQL, Docker, TLS, rate-limit, request-size, logging or cross-workstream validation items above.
