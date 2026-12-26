"""Normalized SQLAlchemy models for TrustLine WS5 PostgreSQL persistence."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Base class shared by all database entities."""


class Artifact(Base):
    __tablename__ = "artifacts"

    digest: Mapped[str] = mapped_column(String(512), primary_key=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Package(Base):
    __tablename__ = "packages"

    purl: Mapped[str] = mapped_column(String(1024), primary_key=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class CommitRecord(Base):
    __tablename__ = "commits"

    commit_sha: Mapped[str] = mapped_column(String(128), primary_key=True)
    repository: Mapped[str | None] = mapped_column(String(512), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SecurityEvent(Base):
    __tablename__ = "security_events"

    event_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    producer: Mapped[str] = mapped_column(String(128), nullable=False)
    subject_type: Mapped[str] = mapped_column(String(32), nullable=False)
    subject_id: Mapped[str] = mapped_column(String(1024), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_security_events_type_timestamp", "event_type", "timestamp"),
        Index("ix_security_events_producer", "producer"),
        Index("ix_security_events_subject", "subject_type", "subject_id"),
    )


class SecurityFinding(Base):
    __tablename__ = "security_findings"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    finding_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, unique=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    workstream: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    component_purl: Mapped[str | None] = mapped_column(
        String(1024), ForeignKey("packages.purl", ondelete="SET NULL"), nullable=True
    )
    artifact_digest: Mapped[str | None] = mapped_column(
        String(512), ForeignKey("artifacts.digest", ondelete="SET NULL"), nullable=True
    )
    repository: Mapped[str | None] = mapped_column(String(512), nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(
        String(128), ForeignKey("commits.commit_sha", ondelete="SET NULL"), nullable=True
    )
    location: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    evidence_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ground_truth_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_source", "source"),
        Index("ix_findings_artifact", "artifact_digest"),
        Index("ix_findings_detected_at", "detected_at"),
        Index("ix_findings_ground_truth", "ground_truth_id"),
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FindingVulnerability(Base):
    __tablename__ = "finding_vulnerabilities"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_findings.event_id", ondelete="CASCADE"), primary_key=True
    )
    cve_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"), primary_key=True
    )


class BuildRecord(Base):
    __tablename__ = "build_events"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    build_id: Mapped[str] = mapped_column(String(512), nullable=False)
    run_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(
        String(128), ForeignKey("commits.commit_sha", ondelete="SET NULL"), nullable=True
    )
    artifact_digest: Mapped[str | None] = mapped_column(
        String(512), ForeignKey("artifacts.digest", ondelete="SET NULL"), nullable=True
    )
    gate_result: Mapped[str | None] = mapped_column(String(64), nullable=True)
    stage_timings: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)


class PackageDecision(Base):
    __tablename__ = "package_decisions"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    purl: Mapped[str] = mapped_column(String(1024), ForeignKey("packages.purl", ondelete="CASCADE"), nullable=False)
    decision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    rule_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    __table_args__ = (Index("ix_package_decisions_purl", "purl"),)


class SbomPublication(Base):
    __tablename__ = "sbom_publications"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    artifact_digest: Mapped[str] = mapped_column(
        String(512), ForeignKey("artifacts.digest", ondelete="CASCADE"), nullable=False
    )
    sbom_format: Mapped[str | None] = mapped_column(String(128), nullable=True)
    component_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sbom_digest: Mapped[str | None] = mapped_column(String(512), nullable=True)


class AttestationRecord(Base):
    __tablename__ = "attestations"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    artifact_digest: Mapped[str] = mapped_column(
        String(512), ForeignKey("artifacts.digest", ondelete="CASCADE"), nullable=False
    )
    attestation_type: Mapped[str | None] = mapped_column(String(256), nullable=True)
    attestation_digest: Mapped[str | None] = mapped_column(String(512), nullable=True)


class ArtifactSignature(Base):
    __tablename__ = "artifact_signatures"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    artifact_digest: Mapped[str] = mapped_column(
        String(512), ForeignKey("artifacts.digest", ondelete="CASCADE"), nullable=False
    )
    signer_identity: Mapped[str | None] = mapped_column(String(512), nullable=True)
    signature_digest: Mapped[str | None] = mapped_column(String(512), nullable=True)


class PolicyDecision(Base):
    __tablename__ = "policy_decisions"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    artifact_digest: Mapped[str | None] = mapped_column(
        String(512), ForeignKey("artifacts.digest", ondelete="SET NULL"), nullable=True
    )
    workload: Mapped[str | None] = mapped_column(String(512), nullable=True)
    decision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    allowed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class RuntimeAlert(Base):
    __tablename__ = "runtime_alerts"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    artifact_digest: Mapped[str | None] = mapped_column(
        String(512), ForeignKey("artifacts.digest", ondelete="SET NULL"), nullable=True
    )
    alert_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    source: Mapped[str | None] = mapped_column(String(128), nullable=True)
    workload: Mapped[str | None] = mapped_column(String(512), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ground_truth_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class ResponseAction(Base):
    __tablename__ = "response_actions"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    action_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    target_purl: Mapped[str | None] = mapped_column(
        String(1024), ForeignKey("packages.purl", ondelete="SET NULL"), nullable=True
    )
    artifact_digest: Mapped[str | None] = mapped_column(
        String(512), ForeignKey("artifacts.digest", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result: Mapped[str | None] = mapped_column(Text, nullable=True)


class AttackRun(Base):
    __tablename__ = "attack_runs"

    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.event_id", ondelete="CASCADE"), primary_key=True
    )
    attack_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    attack_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ground_truth_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    subject_type: Mapped[str] = mapped_column(String(32), nullable=False)
    subject_id: Mapped[str] = mapped_column(String(1024), nullable=False)
