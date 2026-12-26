# Phase 9 – R5 Knowledge Graph Test Report

**Execution date:** 2026-12-23  
**Workspace:** local `trustline-ws5-starter`  
**Python test runtime:** 3.13.5  
**Neo4j runtime:** not available in this execution environment

## Automated tests

Command executed from `control-plane/`:

```bash
python -m pytest -q
```

Result:

```text
84 passed in 2.74s
```

R5 tests cover:

- Parsing and rejecting versioned package URLs.
- Parameterized package, build, artifact and commit projections.
- Package-version-to-artifact relationships from common finding fields.
- Build-to-commit and build-to-artifact relationships from `build_completed`.
- Runtime-observed workloads and separate admission policy relationships.
- Blast-radius summary aggregation and unknown-package results.
- Package/build lookup using a UTC calendar date.
- Safe handling of a simulated Bolt outage.
- Cypher parameter binding for an adversarially shaped PURL-like string.
- All ten official event types passing through the graph projector without adding new event types.
- Three sample R5 events validating against the common event envelope.
- API authentication, graph result handling, and primary-store persistence when graph projection is unavailable.

## Static checks

- `docker-compose.yml` parses as YAML.
- `openapi.yaml` parses as YAML.
- The original seven shared API paths remain unchanged.
- Neo4j is isolated behind the optional `r5` Compose profile.
- Python compilation succeeds for the backend, mock generator, tests and R5 scripts.

## Not executed / not claimed

- Docker CLI is unavailable in this execution environment.
- A live Neo4j 5 server and Bolt connection were not started.
- The `neo4j==6.4.1` dependency could not be installed here because package index DNS/network access is unavailable.
- No live graph seed, real Cypher server execution, or real Neo4j query latency measurement has been performed.
- PostgreSQL 16 / Docker integration from Phase 5–8 remains a target-lab verification task.

The automated tests use a fake driver to verify query selection, bound parameters,
projection behavior and API handling. They do not prove that the Cypher has been
executed by a live Neo4j server. Run the commands in
`docs/ws5/PHASE9_R5_GUIDE.md` on the lab machine for that verification.
