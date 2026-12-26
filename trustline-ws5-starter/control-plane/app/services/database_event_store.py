"""PostgreSQL-backed event repository with normalized domain records."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.models import (
    Artifact, ArtifactSignature, AttackRun, AttestationRecord, BuildRecord,
    CommitRecord, FindingVulnerability, Package, PackageDecision, PolicyDecision,
    ResponseAction, RuntimeAlert, SbomPublication, SecurityEvent,
    SecurityFinding, Vulnerability,
)


class DatabaseUnavailableError(RuntimeError):
    """Raised when the PostgreSQL service cannot complete an operation."""


def _as_datetime(value: str | datetime | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed


def _artifact_digest(event: dict[str, Any]) -> str | None:
    subject = event.get("subject") or {}
    payload = event.get("payload") or {}
    if subject.get("type") == "artifact" and isinstance(subject.get("id"), str):
        return subject["id"]
    for key in ("image_digest", "artifact"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _package_purl(event: dict[str, Any]) -> str | None:
    subject = event.get("subject") or {}
    payload = event.get("payload") or {}
    if subject.get("type") == "package" and isinstance(subject.get("id"), str):
        return subject["id"]
    for key in ("purl", "target_purl", "component"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip() and value.startswith("pkg:"):
            return value
    return None


def _commit_sha(event: dict[str, Any]) -> str | None:
    payload = event.get("payload") or {}
    finding_commit = payload.get("commit")
    return finding_commit if isinstance(finding_commit, str) and finding_commit else None


class SQLAlchemyEventStore:
    """Repository implementation used by the running Control Plane service."""

    def __init__(self, session_factory: sessionmaker):
        self.session_factory = session_factory

    def add(self, event: dict[str, Any]) -> bool:
        """Persist an event once, keeping its original envelope and typed detail row."""
        try:
            with self.session_factory() as session:
                with session.begin():
                    event_id = UUID(str(event["event_id"]))
                    if session.get(SecurityEvent, event_id) is not None:
                        return False
                    self._persist_event(session, event, event_id)
            return True
        except IntegrityError:
            # A concurrent request may have inserted the same event_id after our check.
            try:
                with self.session_factory() as session:
                    if session.get(SecurityEvent, UUID(str(event["event_id"]))) is not None:
                        return False
            except SQLAlchemyError as exc:
                raise DatabaseUnavailableError("Database operation failed") from exc
            raise
        except SQLAlchemyError as exc:
            raise DatabaseUnavailableError("Database operation failed") from exc

    def _persist_event(self, session: Session, event: dict[str, Any], event_id: UUID) -> None:
        payload = event.get("payload") or {}
        subject = event.get("subject") or {}
        event_type = event["event_type"]
        digest = _artifact_digest(event)
        purl = _package_purl(event)
        commit_sha = _commit_sha(event)

        if digest:
            artifact = session.get(Artifact, digest)
            if artifact is None:
                session.add(Artifact(digest=digest))
            else:
                artifact.last_seen_at = datetime.now(timezone.utc)
        if purl:
            package = session.get(Package, purl)
            if package is None:
                session.add(Package(purl=purl))
            else:
                package.last_seen_at = datetime.now(timezone.utc)
        if commit_sha:
            commit = session.get(CommitRecord, commit_sha)
            if commit is None:
                session.add(CommitRecord(commit_sha=commit_sha, repository=payload.get("repo")))

        # Insert the source envelope first: all normalized rows reference it.
        session.add(SecurityEvent(
            event_id=event_id,
            schema_version=event["schema_version"],
            event_type=event_type,
            timestamp=_as_datetime(event["timestamp"]),
            producer=event["producer"],
            subject_type=subject["type"],
            subject_id=subject["id"],
            payload=payload,
        ))
        session.flush()

        if event_type == "finding":
            self._persist_finding(session, event_id, payload)
        elif event_type == "build_completed":
            session.add(BuildRecord(
                event_id=event_id,
                build_id=str(subject["id"]),
                run_id=payload.get("run_id"),
                commit_sha=payload.get("commit"),
                artifact_digest=digest,
                gate_result=payload.get("gate_result"),
                stage_timings=payload.get("stage_timings_seconds"),
            ))
        elif event_type == "package_decision" and purl:
            session.add(PackageDecision(
                event_id=event_id, purl=purl, decision=payload.get("decision"),
                reason=payload.get("reason"), rule_name=payload.get("rule"),
            ))
        elif event_type == "sbom_published" and digest:
            session.add(SbomPublication(
                event_id=event_id, artifact_digest=digest, sbom_format=payload.get("format"),
                component_count=payload.get("component_count"), sbom_digest=payload.get("sbom_digest"),
            ))
        elif event_type == "attestation_published" and digest:
            session.add(AttestationRecord(
                event_id=event_id, artifact_digest=digest,
                attestation_type=payload.get("attestation_type"),
                attestation_digest=payload.get("digest"),
            ))
        elif event_type == "artifact_signed" and digest:
            session.add(ArtifactSignature(
                event_id=event_id, artifact_digest=digest,
                signer_identity=payload.get("signer_identity"),
                signature_digest=payload.get("signature_digest"),
            ))
        elif event_type == "policy_decision":
            session.add(PolicyDecision(
                event_id=event_id, artifact_digest=digest, workload=payload.get("workload"),
                decision=payload.get("decision"), allowed=payload.get("allowed"),
                reason=payload.get("reason"),
            ))
        elif event_type == "runtime_alert":
            session.add(RuntimeAlert(
                event_id=event_id, artifact_digest=digest, alert_id=payload.get("alert_id"),
                severity=payload.get("severity"), title=payload.get("title"),
                source=payload.get("source") or event.get("producer"),
                workload=payload.get("workload"),
                detected_at=_as_datetime(payload.get("detected_at") or event["timestamp"]),
                ground_truth_id=payload.get("ground_truth_id"),
            ))
        elif event_type == "response_action":
            session.add(ResponseAction(
                event_id=event_id, action_name=payload.get("action"), target_purl=purl,
                artifact_digest=digest, status=payload.get("status"), result=payload.get("result"),
            ))
        elif event_type == "attack_run":
            session.add(AttackRun(
                event_id=event_id, attack_id=payload.get("attack_id"),
                attack_name=payload.get("name"), status=payload.get("status"),
                outcome=payload.get("outcome"), ground_truth_id=payload.get("ground_truth_id"),
                subject_type=subject["type"], subject_id=subject["id"],
            ))

    def _persist_finding(self, session: Session, event_id: UUID, payload: dict[str, Any]) -> None:
        component = payload.get("component")
        if isinstance(component, str) and component.startswith("pkg:"):
            package = session.get(Package, component)
            if package is None:
                session.add(Package(purl=component))
        artifact_digest = payload.get("artifact")
        if isinstance(artifact_digest, str) and artifact_digest:
            artifact = session.get(Artifact, artifact_digest)
            if artifact is None:
                session.add(Artifact(digest=artifact_digest))
        commit_sha = payload.get("commit")
        if isinstance(commit_sha, str) and commit_sha:
            commit = session.get(CommitRecord, commit_sha)
            if commit is None:
                session.add(CommitRecord(commit_sha=commit_sha, repository=payload.get("repo")))

        session.flush()
        session.add(SecurityFinding(
            event_id=event_id,
            finding_id=UUID(str(payload["id"])),
            source=payload["source"],
            workstream=payload["workstream"],
            finding_type=payload["type"],
            severity=payload["severity"],
            title=payload["title"],
            description=payload["description"],
            component_purl=component if isinstance(component, str) and component.startswith("pkg:") else None,
            artifact_digest=artifact_digest,
            repository=payload.get("repo"),
            commit_sha=commit_sha,
            location=payload.get("location"),
            evidence_ref=payload.get("evidence_ref"),
            detected_at=_as_datetime(payload["detected_at"]),
            ground_truth_id=payload.get("ground_truth_id"),
        ))
        # Flush parent rows before inserting association rows. This keeps FK
        # ordering explicit and avoids relying on implicit ORM relationship maps.
        session.flush()
        for cve in payload.get("cve") or []:
            if session.get(Vulnerability, cve) is None:
                session.add(Vulnerability(cve_id=cve))
        session.flush()
        for cve in payload.get("cve") or []:
            session.add(FindingVulnerability(event_id=event_id, cve_id=cve))

    def list_events(self) -> list[dict[str, Any]]:
        """Return complete original event envelopes in ingestion order."""
        try:
            with self.session_factory() as session:
                rows = session.scalars(select(SecurityEvent).order_by(SecurityEvent.received_at, SecurityEvent.event_id)).all()
                result = []
                for row in rows:
                    event_timestamp = row.timestamp
                    if event_timestamp.tzinfo is None:
                        event_timestamp = event_timestamp.replace(tzinfo=timezone.utc)
                    event_timestamp = event_timestamp.astimezone(timezone.utc)
                    result.append({
                        "schema_version": row.schema_version,
                        "event_id": str(row.event_id),
                        "event_type": row.event_type,
                        "timestamp": event_timestamp.isoformat().replace("+00:00", "Z"),
                        "producer": row.producer,
                        "subject": {"type": row.subject_type, "id": row.subject_id},
                        "payload": row.payload,
                    })
                return result
        except SQLAlchemyError as exc:
            raise DatabaseUnavailableError("Database operation failed") from exc

    def health_check(self) -> bool:
        """Check whether the configured database can execute a trivial query."""
        try:
            with self.session_factory() as session:
                session.execute(text("SELECT 1"))
            return True
        except SQLAlchemyError:
            return False

    def clear(self) -> None:
        """Clear all records in dependency order; intended only for tests."""
        from app.models import Base
        try:
            with self.session_factory() as session:
                with session.begin():
                    for table in reversed(Base.metadata.sorted_tables):
                        session.execute(table.delete())
        except SQLAlchemyError as exc:
            raise DatabaseUnavailableError("Database operation failed") from exc
