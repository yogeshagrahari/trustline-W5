"""Neo4j 5 projection store for the WS5 R5 supply-chain graph.

The graph is a query-oriented projection of PostgreSQL's accepted event log.
Every write uses MERGE and stable identifiers so events can be replayed safely.
"""

from __future__ import annotations

import os
from datetime import date
from typing import Any, Protocol


class Neo4jUnavailableError(RuntimeError):
    """Raised when the configured Neo4j graph cannot be reached or queried."""


class Neo4jDriverProtocol(Protocol):
    def execute_query(self, query: str, *, parameters_: dict[str, Any] | None = None, database_: str | None = None): ...
    def verify_connectivity(self) -> None: ...
    def close(self) -> None: ...


SCHEMA_QUERIES = (
    "CREATE CONSTRAINT package_key_unique IF NOT EXISTS FOR (n:Package) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT package_version_purl_unique IF NOT EXISTS FOR (n:PackageVersion) REQUIRE n.purl IS UNIQUE",
    "CREATE CONSTRAINT commit_sha_unique IF NOT EXISTS FOR (n:Commit) REQUIRE n.sha IS UNIQUE",
    "CREATE CONSTRAINT build_id_unique IF NOT EXISTS FOR (n:Build) REQUIRE n.build_id IS UNIQUE",
    "CREATE CONSTRAINT artifact_digest_unique IF NOT EXISTS FOR (n:Artifact) REQUIRE n.digest IS UNIQUE",
    "CREATE CONSTRAINT workload_name_unique IF NOT EXISTS FOR (n:Workload) REQUIRE n.name IS UNIQUE",
    "CREATE CONSTRAINT attack_event_id_unique IF NOT EXISTS FOR (n:AttackRun) REQUIRE n.event_id IS UNIQUE",
    "CREATE CONSTRAINT response_event_id_unique IF NOT EXISTS FOR (n:ResponseAction) REQUIRE n.event_id IS UNIQUE",
)

UPSERT_PACKAGE_QUERY = """
MERGE (p:Package {key: $package_key})
SET p.ecosystem = $ecosystem,
    p.name = $package_name
MERGE (v:PackageVersion {purl: $purl})
SET v.version = $version
MERGE (p)-[:HAS_VERSION]->(v)
"""

UPSERT_ARTIFACT_QUERY = """
MERGE (a:Artifact {digest: $digest})
ON CREATE SET a.first_seen_at = datetime($observed_at)
SET a.last_seen_at = datetime($observed_at)
"""

UPSERT_COMMIT_QUERY = """
MERGE (c:Commit {sha: $commit_sha})
ON CREATE SET c.first_seen_at = datetime($observed_at)
SET c.last_seen_at = datetime($observed_at),
    c.repository = CASE WHEN $repository IS NULL THEN c.repository ELSE $repository END
"""

UPSERT_BUILD_QUERY = """
MERGE (b:Build {build_id: $build_id})
SET b.run_id = $run_id,
    b.completed_at = datetime($completed_at),
    b.gate_result = $gate_result,
    b.source_event_id = $source_event_id
"""

LINK_BUILD_COMMIT_QUERY = """
MATCH (b:Build {build_id: $build_id})
MERGE (c:Commit {sha: $commit_sha})
MERGE (b)-[:BUILT_FROM]->(c)
"""

LINK_BUILD_ARTIFACT_QUERY = """
MATCH (b:Build {build_id: $build_id})
MERGE (a:Artifact {digest: $artifact_digest})
MERGE (b)-[:PRODUCED]->(a)
"""

LINK_PACKAGE_ARTIFACT_QUERY = """
MATCH (v:PackageVersion {purl: $purl})
MERGE (a:Artifact {digest: $artifact_digest})
MERGE (v)-[r:PRESENT_IN]->(a)
ON CREATE SET r.first_observed_at = datetime($observed_at)
SET r.last_observed_at = datetime($observed_at),
    r.evidence_event_id = $event_id
"""

UPSERT_WORKLOAD_QUERY = """
MERGE (w:Workload {name: $workload})
SET w.last_seen_at = datetime($observed_at)
"""

LINK_OBSERVED_WORKLOAD_QUERY = """
MERGE (a:Artifact {digest: $artifact_digest})
MERGE (w:Workload {name: $workload})
MERGE (a)-[r:OBSERVED_IN]->(w)
ON CREATE SET r.first_observed_at = datetime($observed_at)
SET r.last_observed_at = datetime($observed_at),
    r.last_alert_event_id = $event_id
"""

LINK_POLICY_WORKLOAD_QUERY = """
MERGE (a:Artifact {digest: $artifact_digest})
MERGE (w:Workload {name: $workload})
MERGE (a)-[r:POLICY_EVALUATED_FOR]->(w)
SET r.allowed = $allowed,
    r.decision = $decision,
    r.reason = $reason,
    r.evaluated_at = datetime($observed_at),
    r.event_id = $event_id
"""

UPSERT_ATTACK_QUERY = """
MERGE (run:AttackRun {event_id: $event_id})
SET run.attack_id = $attack_id,
    run.name = $attack_name,
    run.status = $status,
    run.outcome = $outcome,
    run.ground_truth_id = $ground_truth_id,
    run.timestamp = datetime($timestamp),
    run.subject_type = $subject_type,
    run.subject_id = $subject_id
"""

UPSERT_RESPONSE_QUERY = """
MERGE (action:ResponseAction {event_id: $event_id})
SET action.name = $action_name,
    action.status = $status,
    action.result = $result,
    action.timestamp = datetime($timestamp),
    action.subject_type = $subject_type,
    action.subject_id = $subject_id
"""

PACKAGE_QUERY = """
MATCH (v:PackageVersion {purl: $purl})<-[:HAS_VERSION]-(p:Package)
RETURN p.key AS package_key, p.ecosystem AS ecosystem,
       p.name AS package_name, v.version AS version
"""

ARTIFACTS_QUERY = """
MATCH (:PackageVersion {purl: $purl})-[:PRESENT_IN]->(a:Artifact)
RETURN DISTINCT a.digest AS digest
ORDER BY digest
"""

BUILDS_QUERY = """
MATCH (:PackageVersion {purl: $purl})-[:PRESENT_IN]->(a:Artifact)<-[:PRODUCED]-(b:Build)
OPTIONAL MATCH (b)-[:BUILT_FROM]->(c:Commit)
RETURN DISTINCT b.build_id AS build_id, b.run_id AS run_id,
       b.gate_result AS gate_result, toString(b.completed_at) AS completed_at,
       c.sha AS commit_sha, a.digest AS artifact_digest
ORDER BY completed_at, build_id
"""

OBSERVED_WORKLOADS_QUERY = """
MATCH (:PackageVersion {purl: $purl})-[:PRESENT_IN]->(a:Artifact)
      -[r:OBSERVED_IN]->(w:Workload)
RETURN DISTINCT w.name AS workload, a.digest AS artifact_digest,
       toString(r.last_observed_at) AS last_observed_at
ORDER BY workload, artifact_digest
"""

POLICY_WORKLOADS_QUERY = """
MATCH (:PackageVersion {purl: $purl})-[:PRESENT_IN]->(a:Artifact)
      -[r:POLICY_EVALUATED_FOR]->(w:Workload)
WHERE r.allowed = true
RETURN DISTINCT w.name AS workload, a.digest AS artifact_digest,
       toString(r.evaluated_at) AS evaluated_at
ORDER BY workload, artifact_digest
"""

BUILDS_ON_DATE_QUERY = """
MATCH (:PackageVersion {purl: $purl})-[:PRESENT_IN]->(a:Artifact)<-[:PRODUCED]-(b:Build)
WHERE date(b.completed_at) = date($used_on)
OPTIONAL MATCH (b)-[:BUILT_FROM]->(c:Commit)
RETURN DISTINCT b.build_id AS build_id, b.run_id AS run_id,
       toString(b.completed_at) AS completed_at, c.sha AS commit_sha,
       a.digest AS artifact_digest, b.gate_result AS gate_result
ORDER BY completed_at, build_id
"""


def parse_package_url(purl: str) -> dict[str, str] | None:
    """Parse the versioned Package URL subset needed for graph identity.

    A PURL is retained verbatim as PackageVersion.purl. This parser only derives
    a stable package key and display properties; it never rewrites the PURL.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    package_path = purl[4:].split("?", 1)[0].split("#", 1)[0]
    before_version, separator, version = package_path.rpartition("@")
    if not separator or not version or "/" not in before_version:
        return None
    ecosystem, package_name = before_version.split("/", 1)
    if not ecosystem or not package_name:
        return None
    return {
        "package_key": f"pkg:{ecosystem}/{package_name}",
        "ecosystem": ecosystem,
        "package_name": package_name.rsplit("/", 1)[-1],
        "version": version,
    }


def _event_time(event: dict[str, Any]) -> str:
    timestamp = event.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("Event timestamp must be an ISO 8601 string")
    return timestamp.replace("+00:00", "Z")


def _artifact_digest(event: dict[str, Any]) -> str | None:
    subject = event.get("subject") or {}
    payload = event.get("payload") or {}
    if subject.get("type") == "artifact" and isinstance(subject.get("id"), str):
        return subject["id"]
    for key in ("artifact", "image_digest"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _package_purl(event: dict[str, Any]) -> str | None:
    subject = event.get("subject") or {}
    payload = event.get("payload") or {}
    if subject.get("type") == "package" and isinstance(subject.get("id"), str):
        return subject["id"]
    for key in ("component", "purl", "target_purl"):
        value = payload.get(key)
        if isinstance(value, str) and value.startswith("pkg:"):
            return value
    return None


class Neo4jGraphStore:
    """Idempotent graph projection and R5 blast-radius queries."""

    def __init__(self, driver: Neo4jDriverProtocol, database: str = "neo4j") -> None:
        self.driver = driver
        self.database = database
        self._schema_ready = False

    @classmethod
    def from_env(cls) -> "Neo4jGraphStore":
        if os.getenv("NEO4J_ENABLED", "false").strip().lower() not in {"1", "true", "yes"}:
            raise Neo4jUnavailableError("Neo4j graph integration is disabled")
        uri = os.getenv("NEO4J_URI", "bolt://neo4j:7687").strip()
        username = os.getenv("NEO4J_USERNAME", "neo4j").strip()
        password = os.getenv("NEO4J_PASSWORD", "").strip()
        database = os.getenv("NEO4J_DATABASE", "neo4j").strip() or "neo4j"
        if not uri or not username or not password:
            raise Neo4jUnavailableError("Neo4j connection settings are incomplete")
        driver = None
        try:
            from neo4j import GraphDatabase

            driver = GraphDatabase.driver(
                uri,
                auth=(username, password),
                connection_timeout=5,
                max_connection_pool_size=20,
            )
            driver.verify_connectivity()
            return cls(driver, database=database)
        except Exception as exc:  # driver, authentication, DNS or connection error
            if driver is not None:
                driver.close()
            raise Neo4jUnavailableError("Neo4j is unavailable") from exc

    def _execute(self, query: str, **parameters: Any) -> list[dict[str, Any]]:
        try:
            records, _summary, _keys = self.driver.execute_query(
                query,
                parameters_=parameters,
                database_=self.database,
            )
            return [record.data() for record in records]
        except Exception as exc:
            raise Neo4jUnavailableError("Neo4j query failed") from exc

    def ensure_schema(self) -> None:
        if self._schema_ready:
            return
        for query in SCHEMA_QUERIES:
            self._execute(query)
        self._schema_ready = True

    def health_check(self) -> bool:
        try:
            self.driver.verify_connectivity()
            self._execute("RETURN 1 AS ok")
            return True
        except Exception:
            return False

    def close(self) -> None:
        self.driver.close()

    def _upsert_package(self, purl: str) -> bool:
        identity = parse_package_url(purl)
        if identity is None:
            return False
        self._execute(UPSERT_PACKAGE_QUERY, purl=purl, **identity)
        return True

    def _upsert_artifact(self, digest: str | None, observed_at: str) -> bool:
        if not digest:
            return False
        self._execute(UPSERT_ARTIFACT_QUERY, digest=digest, observed_at=observed_at)
        return True

    def _upsert_commit(self, sha: str | None, repository: str | None, observed_at: str) -> bool:
        if not sha:
            return False
        self._execute(
            UPSERT_COMMIT_QUERY,
            commit_sha=sha,
            repository=repository,
            observed_at=observed_at,
        )
        return True

    def project_event(self, event: dict[str, Any]) -> None:
        """Project supported event relationships into Neo4j using idempotent MERGE."""
        self.ensure_schema()
        event_type = event.get("event_type")
        payload = event.get("payload") or {}
        subject = event.get("subject") or {}
        event_id = str(event.get("event_id", ""))
        observed_at = _event_time(event)
        digest = _artifact_digest(event)
        purl = _package_purl(event)

        if event_type == "build_completed":
            build_id = str(subject.get("id") or payload.get("build_id") or payload.get("run_id") or "")
            if not build_id:
                return
            commit_sha = payload.get("commit")
            self._execute(
                UPSERT_BUILD_QUERY,
                build_id=build_id,
                run_id=payload.get("run_id"),
                completed_at=observed_at,
                gate_result=payload.get("gate_result"),
                source_event_id=event_id,
            )
            if self._upsert_commit(commit_sha, payload.get("repo"), observed_at):
                self._execute(LINK_BUILD_COMMIT_QUERY, build_id=build_id, commit_sha=commit_sha)
            if self._upsert_artifact(digest, observed_at):
                self._execute(
                    LINK_BUILD_ARTIFACT_QUERY,
                    build_id=build_id,
                    artifact_digest=digest,
                )
            return

        if event_type == "finding":
            package_ready = self._upsert_package(purl) if purl else False
            artifact_ready = self._upsert_artifact(digest, observed_at)
            self._upsert_commit(payload.get("commit"), payload.get("repo"), observed_at)
            if package_ready and artifact_ready:
                self._execute(
                    LINK_PACKAGE_ARTIFACT_QUERY,
                    purl=purl,
                    artifact_digest=digest,
                    observed_at=observed_at,
                    event_id=event_id,
                )
            return

        if event_type == "package_decision":
            if self._upsert_package(purl):
                self._execute(
                    "MATCH (v:PackageVersion {purl: $purl}) "
                    "SET v.last_decision = $decision, v.last_decision_reason = $reason, "
                    "v.last_decision_at = datetime($observed_at), v.last_decision_event_id = $event_id",
                    purl=purl,
                    decision=payload.get("decision"),
                    reason=payload.get("reason"),
                    observed_at=observed_at,
                    event_id=event_id,
                )
            return

        if event_type in {"sbom_published", "attestation_published", "artifact_signed"}:
            if self._upsert_artifact(digest, observed_at):
                if event_type == "sbom_published":
                    query = "MATCH (a:Artifact {digest: $digest}) SET a.sbom_event_received = true, a.sbom_event_at = datetime($observed_at)"
                elif event_type == "attestation_published":
                    query = "MATCH (a:Artifact {digest: $digest}) SET a.attestation_event_received = true, a.attestation_event_at = datetime($observed_at)"
                else:
                    query = "MATCH (a:Artifact {digest: $digest}) SET a.signature_event_received = true, a.signature_event_at = datetime($observed_at)"
                self._execute(query, digest=digest, observed_at=observed_at)
            return

        if event_type == "policy_decision" and digest and isinstance(payload.get("workload"), str):
            self._upsert_artifact(digest, observed_at)
            self._execute(
                LINK_POLICY_WORKLOAD_QUERY,
                artifact_digest=digest,
                workload=payload["workload"],
                allowed=payload.get("allowed") is True,
                decision=payload.get("decision"),
                reason=payload.get("reason"),
                observed_at=observed_at,
                event_id=event_id,
            )
            return

        if event_type == "runtime_alert" and digest and isinstance(payload.get("workload"), str):
            self._upsert_artifact(digest, observed_at)
            self._execute(
                LINK_OBSERVED_WORKLOAD_QUERY,
                artifact_digest=digest,
                workload=payload["workload"],
                observed_at=observed_at,
                event_id=event_id,
            )
            return

        if event_type == "response_action":
            self._execute(
                UPSERT_RESPONSE_QUERY,
                event_id=event_id,
                action_name=payload.get("action"),
                status=payload.get("status"),
                result=payload.get("result"),
                timestamp=observed_at,
                subject_type=subject.get("type"),
                subject_id=subject.get("id"),
            )
            return

        if event_type == "attack_run":
            self._execute(
                UPSERT_ATTACK_QUERY,
                event_id=event_id,
                attack_id=payload.get("attack_id"),
                attack_name=payload.get("name"),
                status=payload.get("status"),
                outcome=payload.get("outcome"),
                ground_truth_id=payload.get("ground_truth_id"),
                timestamp=observed_at,
                subject_type=subject.get("type"),
                subject_id=subject.get("id"),
            )

    def blast_radius(self, component: str) -> dict[str, Any]:
        """Return event-derived package, artifact, build and workload relationships."""
        if parse_package_url(component) is None:
            raise ValueError("component must be a versioned package URL (purl)")
        self.ensure_schema()
        package_records = self._execute(PACKAGE_QUERY, purl=component)
        if not package_records:
            return {
                "component": component,
                "status": "not_found",
                "summary": {
                    "affected_builds": 0,
                    "affected_artifacts": 0,
                    "observed_workloads": 0,
                    "admission_allowed_workloads": 0,
                },
                "builds": [],
                "artifacts": [],
                "workloads": {"observed": [], "admission_allowed": []},
                "basis": "event-derived graph relationships",
            }

        package = package_records[0]
        artifacts = self._execute(ARTIFACTS_QUERY, purl=component)
        builds = self._execute(BUILDS_QUERY, purl=component)
        observed_workloads = self._execute(OBSERVED_WORKLOADS_QUERY, purl=component)
        policy_workloads = self._execute(POLICY_WORKLOADS_QUERY, purl=component)
        return {
            "component": component,
            "status": "found",
            "package": package,
            "summary": {
                "affected_builds": len(builds),
                "affected_artifacts": len(artifacts),
                "observed_workloads": len(observed_workloads),
                "admission_allowed_workloads": len(policy_workloads),
            },
            "builds": builds,
            "artifacts": [item["digest"] for item in artifacts],
            "workloads": {
                "observed": observed_workloads,
                "admission_allowed": policy_workloads,
            },
            "basis": "event-derived graph relationships",
            "limitations": [
                "Package-to-artifact links are created from common findings carrying both component PURL and artifact digest.",
                "Build links require build_completed events carrying the produced image digest.",
                "Observed workloads require runtime_alert events carrying artifact digest and workload.",
                "Admission-allowed workloads are potential targets, not proof of a running workload.",
                "SBOM component_count alone does not identify package membership.",
            ],
        }

    def package_builds_on_date(self, component: str, used_on: date) -> list[dict[str, Any]]:
        """List builds for images linked to a package version on a UTC calendar date."""
        if parse_package_url(component) is None:
            raise ValueError("component must be a versioned package URL (purl)")
        self.ensure_schema()
        return self._execute(
            BUILDS_ON_DATE_QUERY,
            purl=component,
            used_on=used_on.isoformat(),
        )
