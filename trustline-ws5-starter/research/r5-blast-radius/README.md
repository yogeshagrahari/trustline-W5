# R5 – Neo4j Knowledge Graph and Blast Radius

Tier 2 implementation for the WS5 Control Plane. The graph is a projection of the
PostgreSQL event log; PostgreSQL remains the primary persisted record.

## Graph model

- `(:Package {key, ecosystem, name})`
- `(:PackageVersion {purl, version})`
- `(:Commit {sha, repository})`
- `(:Build {build_id, run_id, completed_at, gate_result})`
- `(:Artifact {digest})`
- `(:Workload {name})`
- `(:AttackRun {event_id, ...})`
- `(:ResponseAction {event_id, ...})`

Relationships:

- `(Package)-[:HAS_VERSION]->(PackageVersion)`
- `(Build)-[:BUILT_FROM]->(Commit)`
- `(Build)-[:PRODUCED]->(Artifact)`
- `(PackageVersion)-[:PRESENT_IN]->(Artifact)`
- `(Artifact)-[:OBSERVED_IN]->(Workload)`
- `(Artifact)-[:POLICY_EVALUATED_FOR {allowed, decision, ...}]->(Workload)`

A package-version-to-artifact relationship is created from the official common
finding fields only when a finding carries both `component` (PURL) and `artifact`
(image digest). A build-to-image relationship comes from `build_completed`
(`commit`, `run_id`, `gate_result`, `image_digest` plus the subject build ID). A
runtime workload relationship comes from a `runtime_alert` containing both an
artifact digest and workload name. An allowed policy decision is kept distinct
from a runtime-observed workload: admission allowed does not prove that a pod is
running.

The shared guide describes `sbom_published` as carrying the image digest and
component count, but does not define a component list. Therefore this graph does
not infer package membership from `component_count`. A component-level SBOM
payload would need an agreed producer contract before it can create graph edges.

## Start R5 with Docker Compose

The Neo4j service is an optional Compose profile so the Tier 1 WS5 service can
start independently. Neo4j uses the documented ports 7474 and 7687 and a
persistent volume. The image is pinned to the Neo4j 5.26 Community line.

1. Copy `control-plane/.env.example` to `control-plane/.env` if not already done.
2. Set a strong fake local-lab value for `NEO4J_PASSWORD` (the Compose file does not supply a usable default).
3. Set `NEO4J_ENABLED=true`.
4. From the repository root, start the shared Docker network and WS5 services:

```bash
docker network inspect trustline-lab >/dev/null 2>&1 || docker network create trustline-lab
cd control-plane
docker compose --profile r5 --env-file .env up -d --build
# Check that neo4j is healthy before sending API events:
docker compose --profile r5 --env-file .env ps
```

The API connects to `bolt://neo4j:7687` over `trustline-lab`. The Neo4j Browser
is exposed on `http://localhost:7474`; Bolt is exposed on `localhost:7687`.

## Sample graph data

With the R5 profile running and `NEO4J_ENABLED=true`, load the same environment
variables into the shell before running the host-side scripts:

```bash
cd <repository-root>
set -a
. control-plane/.env
set +a
PYTHONPATH=control-plane python research/r5-blast-radius/app/seed_sample_graph.py
```

The deterministic, harmless fixture connects:

`pkg:pypi/urllib3@2.0.0 -> Artifact digest -> Build -> Commit -> Workload`

Then query the official blast-radius API:

```bash
curl --fail-with-body \
  -H "Authorization: Bearer $TRUSTLINE_API_TOKEN" \
  "http://localhost:8000/api/v1/graph/blast-radius?component=pkg%3Apypi%2Furllib3%402.0.0"
```

## Find builds by UTC date

The shared API contract only defines the blast-radius endpoint. To avoid
silently adding an unapproved shared endpoint, date-specific package usage is
provided as a research CLI:

```bash
PYTHONPATH=control-plane python research/r5-blast-radius/app/query_package_usage.py \
  --component 'pkg:pypi/urllib3@2.0.0' --date 2026-12-23
```

The CLI interprets the requested date as a UTC calendar date.

## Recovery / re-projection

If Neo4j is unavailable while PostgreSQL is healthy, event ingestion persists
into PostgreSQL and returns HTTP 503 when R5 is enabled. A producer can retry
the same `event_id` after graph recovery. For a broader recovery, replay the
PostgreSQL event log:

```bash
set -a
. control-plane/.env
set +a
PYTHONPATH=control-plane python research/r5-blast-radius/app/rebuild_graph.py
```

Writes use Cypher `MERGE` and are idempotent. The replay script does not delete
existing nodes. If graph data must be reset, perform a reviewed manual backup
and reset procedure rather than running an implicit destructive command.

## Tests

From `control-plane/`:

```bash
python -m pytest -q
```

Tests use a fake Neo4j driver for deterministic unit coverage. A real Neo4j 5
integration test still needs to be executed on a machine with Docker and the
configured `r5` profile.

## Limitations

- The graph is only as complete as events received from all producers.
- `finding.component` plus `finding.artifact` is the evidence used for package-to-image membership.
- A `build_completed` event must provide an image digest to connect build and image.
- Runtime workload impact requires a `runtime_alert` with both artifact digest and workload.
- `policy_decision.allowed=true` indicates an admission allowance, not proof of runtime deployment.
- SBOM component lists are not specified in the shared event guide; component count alone is not enough to create membership edges.
- Neo4j graph queries are event-derived impact analysis, not proof of exploitability.
