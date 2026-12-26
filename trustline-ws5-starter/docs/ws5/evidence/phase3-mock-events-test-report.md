# WS5 Phase 3 – Mock Event Generator Test Evidence

**Execution date:** 23 December 2026  
**Workspace:** local `trustline-ws5-starter` copy  
**Python used for this run:** 3.13.5 (Python 3.11 was not installed in the execution environment)

## Implemented

- Ten JSON fixture files cover all ten `event_type` values listed in Workflow Guide Section 5.6.
- One deliberately invalid finding fixture uses `severity: urgent`.
- `python -m mock_events.generator --validate-only` validates all ten supported envelopes against the existing Pydantic contract model and confirms the invalid fixture is rejected.
- `--send` posts fixture envelopes to `POST /api/v1/events` with a Bearer token read from `TRUSTLINE_API_TOKEN`.
- `--include-invalid` also posts the invalid fixture and expects HTTP 422.
- `--new-ids` refreshes UUIDv4 identifiers; `--repeat` supports repeatable test passes.
- Sender destinations are restricted to local lab names: `localhost`, `127.0.0.1`, `::1`, and `control-plane`.
- Non-finding payload examples are explicitly documented as illustrative because the official guide does not define their complete mandatory payload schemas.

## Results

| Check | Result |
|---|---|
| Automated pytest suite | **11 passed** |
| Fixture validation | **10 valid event types passed** |
| Invalid finding fixture | **Rejected as expected by Pydantic** |
| Sender transport test | **HTTP 202 and HTTP 422 verified against a local test receiver** |
| Local destination restriction | **Passed** |
| Python compile check | **Passed** |
| OpenAPI YAML parse | **Passed; 7 paths present** |

## Known integration blocker

The current FastAPI application still implements only `/health`. A direct request to `POST /api/v1/events` using FastAPI TestClient returned **HTTP 404**. Therefore, the generator's real Control Plane ingestion path is **not yet proven**. Phase 4 must implement the event-ingestion route and schema validation; then run:

```bash
python -m mock_events.generator --send --include-invalid
```

Expected integrated result: every valid sample receives HTTP 202 and the invalid finding receives HTTP 422. PostgreSQL persistence remains a later Phase 5 item.

## Environment limitations

- Python 3.11 is not installed in the execution environment; the test run used Python 3.13.5.
- Docker is not installed; Compose startup was not tested.
- The local test receiver verifies HTTP sender mechanics only; it is not the real Control Plane API.
