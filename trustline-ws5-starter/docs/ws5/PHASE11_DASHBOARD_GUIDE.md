# Phase 11 – TrustLine Security Dashboard Integration

## Included dashboard

The React dashboard is integrated at `control-plane/dashboard/` and is part of the
existing WS5 Compose stack. It uses the current FastAPI service on port `8000`;
it does not introduce another backend or change the shared API paths.

The interface includes:

- Overview metrics and recent security findings
- Finding search and severity/source/artifact filters
- Artifact evidence and package-decision views
- Policy decisions, runtime alerts and response-action views when the API
  returns those records
- R5 blast-radius graph, UTC build-date filtering, image digest table and
  workload-evidence view

Missing values are displayed as not reported. The dashboard's risk index is a
triage heuristic, not a policy decision or independent security verification.

## Start the integrated stack

From the repository root:

```bash
cp control-plane/.env.example control-plane/.env
# Replace TRUSTLINE_API_TOKEN and POSTGRES_PASSWORD with local random secrets.
# Set NEO4J_PASSWORD before enabling the optional R5 profile.
docker network inspect trustline-lab >/dev/null 2>&1 || docker network create trustline-lab
docker compose --env-file control-plane/.env -f control-plane/docker-compose.yml up -d --build
```

Open the dashboard at `http://localhost:3000` and the API documentation at
`http://localhost:8000/docs`. The dashboard service is bound to the local
loopback interface. It starts after the Control Plane health check succeeds.

The sample environment permits the browser origin `http://localhost:3000`.
The R5 page can be explored in sample mode without Neo4j. For live graph
queries, set `NEO4J_ENABLED=true` and a local `NEO4J_PASSWORD` in
`control-plane/.env`, then start the optional graph profile:

```bash
docker compose --profile r5 --env-file control-plane/.env -f control-plane/docker-compose.yml up -d --build
```

Wait for Neo4j to become healthy before sending graph-backed events or calling
the live blast-radius API.
For a different dashboard hostname or port, update `CORS_ALLOWED_ORIGINS` to
the exact browser origin and set `VITE_API_BASE_URL` to an API URL reachable
from the user's browser. `VITE_API_BASE_URL` is compiled into the dashboard
image at build time; rebuild the dashboard after changing it. Never put
`TRUSTLINE_API_TOKEN`, database passwords or Neo4j credentials in a `VITE_*`
variable.

## Connect the dashboard

In the dashboard, choose **Connect API**, enter the configured
`TRUSTLINE_API_TOKEN`, and connect. The token remains in page memory and is
sent as `Authorization: Bearer <token>` on API requests; it is not stored in
local storage, session storage or cookies.

For local frontend development instead of the container:

```bash
cd control-plane/dashboard
cp .env.example .env
npm install
npm run dev
```

The Vite server listens on `http://localhost:3000`, matching the sample CORS
allowlist. Ensure the API is running at the value of `VITE_API_BASE_URL`.

## API contract mapping

The dashboard consumes only existing WS5 endpoints:

| Endpoint | Dashboard use |
|---|---|
| `GET /health` | API connection/readiness |
| `GET /api/v1/metrics/summary` | Overview counts and summary panels |
| `GET /api/v1/findings` | Findings, artifact and package discovery |
| `GET /api/v1/artifacts/{digest}` | Artifact details and evidence records |
| `GET /api/v1/packages/{purl}` | Package findings and decisions |
| `GET /api/v1/graph/blast-radius?component={purl}` | R5 blast-radius analysis |

All endpoints remain protected by the existing shared Bearer-token dependency.
The dashboard's API normalizer maps the current R5 response shape
(`status`, `summary`, string-valued `artifacts`, and the separate
`workloads.observed` / `workloads.admission_allowed` arrays) into the UI model.
An admission-allowed workload is displayed as an admission-evidence link, not
as proof that the workload is running. Runtime-observed and admission-allowed
links remain distinguishable.

## Known contract boundaries

The shared API does not define global artifact-list, global package-list,
dedicated policy-decision, dedicated runtime-alert or response-history routes.
The dashboard discovers artifact digests and package PURLs from findings and
then calls the existing per-item detail APIs. Policy, runtime and response
views display records supplied by the existing metrics/detail responses; they
do not invent new endpoints or records when the backend does not return them.

The R5 graph only contains relationships projected from accepted events. A
missing edge is missing evidence, not proof of no impact. The graph's
admission-allowed links do not establish runtime deployment, and runtime
observations do not prove that vulnerable code was executed or exploited.

## Verification commands

From `control-plane/dashboard/`:

```bash
npm test
npm run build
```

From `control-plane/`:

```bash
python -m pytest -q
```

A successful local/unit test run does not replace live Docker, PostgreSQL 16,
browser-to-API CORS, or Neo4j 5 verification in the TrustLine lab.
