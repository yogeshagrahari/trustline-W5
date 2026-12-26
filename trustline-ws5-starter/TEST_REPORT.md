# Integrated TrustLine WS5 Verification Report

Date: 24 December 2026

## Verified

| Check | Result | Notes |
|---|---|---|
| Dashboard unit tests | PASS | `npm test`: 11 passed, 0 failed. Includes direct tests for the existing WS5 Neo4j response contract and not-found status. |
| Backend regression suite | PASS | `python -m pytest -q` from `control-plane/`: 84 passed. |
| Dashboard JavaScript syntax | PASS | `node --check` passed for API client, normalizers and Vite config. |
| JSX/JS transpile check | PASS | TypeScript transpile check parsed all 8 source JS/JSX modules with 0 syntax errors. |
| Python compile check | PASS | `compileall` passed for `control-plane/app`. |
| Compose YAML | PASS | YAML parsed; services are postgres, control-plane, dashboard and optional neo4j. Dashboard binds to `127.0.0.1:3000`. |
| OpenAPI YAML | PASS | `control-plane/openapi.yaml` parsed successfully. |
| Package JSON | PASS | Dashboard `package.json` parsed successfully. |
| ZIP archive | PASS | Final archive created and `zipfile.testzip()` returned no errors. |

## Not verified in this environment

- `npm run build` could not run because the Vite executable is not installed/available in this environment (`vite: Permission denied`). No `node_modules` directory or package lock was included in the source archive.
- Docker image build and live Compose startup were not run.
- Browser-to-API CORS and the live dashboard flow were not tested against a running PostgreSQL service.
- Live Neo4j 5 startup, graph projection and API queries were not run; the existing R5 backend tests use a fake driver.

## Integration notes

- The redesigned React app is installed under `control-plane/dashboard/`.
- The dashboard calls the existing WS5 endpoints and does not introduce a duplicate backend router.
- The existing PostgreSQL-backed event store, Neo4j graph store, authentication dependencies and event-projection lifecycle were retained.
- The dashboard normalizer adapts the existing R5 API response (`status`, `summary`, string `artifacts`, and separate observed/admission-allowed workload lists).
- Runtime-observed workload records remain distinct from admission-allowed policy records.
- Compose now starts the dashboard service on local port 3000; `CORS_ALLOWED_ORIGINS` and `VITE_API_BASE_URL` are configurable using `control-plane/.env`.
