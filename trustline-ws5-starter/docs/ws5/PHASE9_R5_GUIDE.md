# Phase 9 – R5 Neo4j Knowledge Graph and Blast-Radius Research

## Goal

Implement the WS5 Tier 2 R5 graph in Neo4j 5. The graph links package versions,
commits, builds, container images and workloads. PostgreSQL remains the primary
event store; Neo4j is a query-oriented projection.

## Files

- `control-plane/app/services/neo4j_graph_store.py`: graph schema, safe parameterized Cypher, event projection, blast-radius query and UTC date query.
- `control-plane/app/api/v1/graph.py`: authenticated official blast-radius endpoint and graph health endpoint.
- `control-plane/app/api/v1/dependencies.py`: lazy Neo4j dependency.
- `research/r5-blast-radius/cypher/queries.cypher`: readable research query reference.
- `research/r5-blast-radius/fixtures/sample_graph_events.json`: harmless sample envelopes.
- `research/r5-blast-radius/app/seed_sample_graph.py`: idempotent sample fixture loader.
- `research/r5-blast-radius/app/query_package_usage.py`: date-specific package/build research query CLI.
- `research/r5-blast-radius/app/rebuild_graph.py`: replay PostgreSQL events after Neo4j downtime.

## Graph concepts in simple words

A node is an entity (package, build, image, workload). A relationship is a
link between two entities. For example, `(:Build)-[:PRODUCED]->(:Artifact)`
means that a build produced a particular image digest.

`MERGE` is used instead of blind `CREATE`: repeated events update/reuse the
same graph identity rather than producing duplicate nodes. All request values
are sent as Cypher parameters; user-supplied PURLs are never concatenated into
query text.

## Event-to-graph mapping

| Event | Graph projection |
|---|---|
| `finding` | PackageVersion, Artifact and `PRESENT_IN` when both component PURL and artifact digest exist; optional Commit node |
| `package_decision` | Package and PackageVersion decision properties |
| `build_completed` | Build, Commit, Artifact, `BUILT_FROM`, `PRODUCED` |
| `sbom_published` | Artifact evidence-presence indicator only; component count does not identify packages |
| `attestation_published` | Artifact attestation-presence indicator |
| `artifact_signed` | Artifact signature-event-presence indicator |
| `policy_decision` | Artifact and `POLICY_EVALUATED_FOR` Workload relationship; allowed status retained |
| `runtime_alert` | Artifact and `OBSERVED_IN` Workload relationship |
| `response_action` | ResponseAction event node |
| `attack_run` | AttackRun event node |

## Official API

`GET /api/v1/graph/blast-radius?component={purl}` remains the shared contract.
It returns known artifacts, builds, runtime-observed workloads and admission-
allowed workloads. Results include an explicit basis and limitations list.

Package usage by a particular date is available through the Tier 2 research CLI
rather than adding an unapproved endpoint to the shared API contract.

## Reliability design

- Neo4j is opt-in with `NEO4J_ENABLED=false` by default.
- Start Neo4j through the Compose `r5` profile.
- PostgreSQL is the primary durable source.
- Graph writes are idempotent.
- If R5 is enabled and projection fails, ingestion returns 503 after PostgreSQL
  has persisted the event; retry the same event ID after Neo4j recovers.
- `rebuild_graph.py` replays PostgreSQL's event log without deleting graph data.

## Verification

Automated tests use a fake driver, which verifies that projections and parameter
binding are assembled correctly without claiming a real Neo4j server was run.
A real lab test must start the Compose profile, seed sample graph events, call
the blast-radius endpoint, and query the package usage CLI.
