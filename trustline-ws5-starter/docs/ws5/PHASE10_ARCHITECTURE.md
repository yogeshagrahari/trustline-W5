# Phase 10 – WS5 Architecture and Data Flow

**Project:** TrustLine – Group 05  
**Workstream:** WS5 – Control Plane and Security Intelligence  
**Status:** Architecture documentation for the local WS5 workspace

## 1. Scope and ownership

WS5 owns `/control-plane` and `/research/r5-blast-radius`. WS5 also contributes its required documentation under `/docs/ws5/`. WS4 owns the root `Makefile` and shared lab orchestration. This architecture does not change any shared endpoint, port, service name, folder ownership rule, event envelope or finding schema from the TrustLine Workflow Guide.

## 2. Logical component architecture

```mermaid
flowchart TB
  subgraph Producers[TrustLine event producers]
    WS1[WS1 Source Security]
    WS2[WS2 Dependency Firewall]
    WS3[WS3 CI/CD Pipeline]
    WS4[WS4 Evidence and Admission]
    WS6[WS6 Runtime and Attack Lab]
  end

  subgraph WS5[WS5 Control Plane]
    API[FastAPI API\ncontrol-plane :8000]
    AUTH[Bearer token authentication]
    VALIDATE[Common envelope and finding validation]
    STORE[SQLAlchemy event repository]
    QUERY[Findings / Artifact / Package / Metrics queries]
    GRAPHPROJ[Optional R5 event projection]
  end

  PG[(PostgreSQL 16\npostgres :5432)]
  NEO[(Neo4j 5\nneo4j :7474 / :7687\noptional R5 profile)]

  WS1 -->|common event envelope| API
  WS2 -->|common event envelope| API
  WS3 -->|common event envelope| API
  WS4 -->|common event envelope| API
  WS6 -->|common event envelope| API
  API --> AUTH --> VALIDATE --> STORE
  STORE <--> PG
  STORE --> QUERY
  STORE --> GRAPHPROJ
  GRAPHPROJ <--> NEO
  QUERY --> API
```

**Interpretation:** PostgreSQL is the primary durable event store. Neo4j is a Tier 2 query-oriented projection and is disabled by default. External API consumers use the authenticated FastAPI routes; they do not connect directly to either database.

## 3. Event-ingestion sequence

```mermaid
sequenceDiagram
  participant P as WS1/WS2/WS3/WS4/WS6 producer
  participant A as FastAPI control-plane
  participant T as Bearer-token dependency
  participant V as Pydantic contract model
  participant DB as PostgreSQL event store
  participant G as Neo4j (optional R5)

  P->>A: POST /api/v1/events + event envelope
  A->>T: Validate Authorization: Bearer token
  T-->>A: Authenticated
  A->>V: Validate common envelope
  V-->>A: Validated event
  A->>DB: Persist original envelope + normalized detail rows
  DB-->>A: Commit / duplicate identity result
  opt NEO4J_ENABLED=true
    A->>G: Project supported relationships with parameterized MERGE
    G-->>A: Projection result
  end
  A-->>P: HTTP 202 accepted / duplicate acknowledged
```

Error outcomes:

- Missing or incorrect request credentials: HTTP 401.
- Missing server-side `TRUSTLINE_API_TOKEN`: authenticated API fails closed with HTTP 503.
- Invalid event envelope or finding: HTTP 422.
- PostgreSQL unavailable: HTTP 503, with sanitized response details.
- Neo4j projection unavailable while R5 is enabled: event remains in PostgreSQL and ingestion returns HTTP 503 with a retry instruction using the same `event_id`.

## 4. Contract boundaries

### Common event envelope

The shared envelope uses `schema_version`, `event_id`, `event_type`, `timestamp`, `producer`, `subject` and `payload`. The supported event types are `finding`, `package_decision`, `build_completed`, `sbom_published`, `attestation_published`, `artifact_signed`, `policy_decision`, `runtime_alert`, `response_action` and `attack_run`.

### Common finding format

A `finding` payload follows Section 5.5 and includes `schema_version`, `id`, `source`, `workstream`, `type`, `severity`, `title`, `description`, `component`, `artifact`, `repo`, `commit`, `location`, `cve`, `evidence_ref`, `detected_at` and `ground_truth_id`. Non-applicable values are null. Severity is limited to `critical`, `high`, `medium`, `low`, `info`.

### Producer-owned payload detail

The workflow guide does not define every field inside all non-finding event payloads. The mock payloads for these event types are illustrative. WS5 preserves the producer payload and avoids stricter event-specific validation until the owning workstream confirms its exact contract.

## 5. PostgreSQL conceptual data model

The migration defines normalized event detail tables around `security_events`. The source envelope is retained so original producer information is not lost.

- `security_events`: one accepted event per UUID `event_id`; includes envelope metadata and original JSON payload.
- `security_findings`: typed finding details, with links to package, artifact and commit identities where present.
- `vulnerabilities` and `finding_vulnerabilities`: CVE identity and the many-to-many link from findings to CVEs.
- `packages`, `artifacts`, `commits`: shared identity tables used by typed detail rows.
- `build_events`, `package_decisions`: build and package decision details.
- `sbom_publications`, `attestations`, `artifact_signatures`: evidence event records.
- `policy_decisions`, `runtime_alerts`, `response_actions`, `attack_runs`: operational and validation event details.

The original schema and migration are documented in `PHASE5_SCHEMA.md` and `control-plane/PHASE5_DATABASE_GUIDE.md`. PostgreSQL-specific runtime behavior still needs a live PostgreSQL 16 test; SQLite is used by the automated repository test suite as an adapter.

## 6. R5 graph projection

```mermaid
flowchart LR
  C[Commit] -->|BUILT_FROM| B[Build]
  B -->|PRODUCED| A[Artifact]
  P[Package] -->|HAS_VERSION| PV[PackageVersion]
  PV -->|PRESENT_IN| A
  A -->|OBSERVED_IN| W[Runtime-observed Workload]
  A -->|POLICY_EVALUATED_FOR| PW[Admission-evaluated Workload]
```

R5 only creates relationships supported by received event data. In particular:

- `finding` links `PackageVersion` to `Artifact` only when both `component` PURL and artifact digest are present.
- `build_completed` links a build to its commit and image when the relevant fields are present.
- `runtime_alert` can establish an observed workload relationship when artifact digest and workload are present.
- `policy_decision` is represented separately; an admission allowance is not proof that the workload is running.
- `sbom_published` carries a component count in the shared guide, not a component list. Component membership is not inferred from the count.

All Cypher request values are passed as parameters. `MERGE` and stable identifiers make projection/replay idempotent. PostgreSQL remains the primary source used by the graph rebuild utility.

## 7. Runtime services and ports

| Component | Service name | Port | Status in this workspace |
|---|---|---:|---|
| FastAPI Control Plane | `control-plane` | 8000 | Compose service defined; live Docker run pending |
| PostgreSQL | `postgres` | 5432 | Compose service defined; live PostgreSQL 16 run pending |
| Neo4j 5 | `neo4j` | 7474, 7687 | Optional `r5` Compose profile; live run pending |

All services use `trustline-lab`. The Compose file expects this to be an externally created network, consistent with WS4's ownership of shared lab orchestration. WS5 does not own or overwrite the root Makefile.
