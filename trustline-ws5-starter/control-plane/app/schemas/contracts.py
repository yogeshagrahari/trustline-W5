"""Pydantic models for the official TrustLine common event contracts.

The common finding format is fully described by the workflow guide. The event
payloads for non-finding event types are preserved as objects until each
producer supplies its agreed type-specific example/schema.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["critical", "high", "medium", "low", "info"]
FindingType = Literal[
    "vulnerability",
    "secret",
    "misconfiguration",
    "license",
    "malicious-package",
    "policy-violation",
    "runtime-alert",
]
EventType = Literal[
    "finding",
    "package_decision",
    "build_completed",
    "sbom_published",
    "attestation_published",
    "artifact_signed",
    "policy_decision",
    "runtime_alert",
    "response_action",
    "attack_run",
]
SubjectType = Literal["artifact", "package", "commit", "build"]


def _require_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError("timestamp must include the UTC timezone")
    return value


def _require_uuid_v4(value: UUID) -> UUID:
    if value.version != 4:
        raise ValueError("identifier must be a UUID version 4")
    return value


class FindingLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str | None
    line: int | None


class CommonFinding(BaseModel):
    """The Section 5.5 common finding structure; non-applicable fields are null."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    id: UUID
    source: str = Field(min_length=1)
    workstream: int = Field(ge=1, le=6)
    type: FindingType
    severity: Severity
    title: str = Field(min_length=1)
    description: str
    component: str | None
    artifact: str | None
    repo: str | None
    commit: str | None
    location: FindingLocation | None
    cve: list[str] | None
    evidence_ref: str | None
    detected_at: datetime
    ground_truth_id: str | None

    @field_validator("id")
    @classmethod
    def validate_uuid_version(cls, value: UUID) -> UUID:
        return _require_uuid_v4(value)

    @field_validator("detected_at")
    @classmethod
    def validate_detection_time(cls, value: datetime) -> datetime:
        return _require_utc(value)


class EventSubject(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: SubjectType
    id: str = Field(min_length=1)


class CommonEventEnvelope(BaseModel):
    """The Section 5.6 event envelope."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    event_id: UUID
    event_type: EventType
    timestamp: datetime
    producer: str = Field(pattern=r"^ws[1-6]-\S+$")
    subject: EventSubject
    payload: dict[str, Any]

    @field_validator("event_id")
    @classmethod
    def validate_event_uuid_version(cls, value: UUID) -> UUID:
        return _require_uuid_v4(value)

    @field_validator("timestamp")
    @classmethod
    def validate_event_time(cls, value: datetime) -> datetime:
        return _require_utc(value)

    @model_validator(mode="after")
    def validate_finding_payload(self) -> "CommonEventEnvelope":
        # The common finding schema always has severity. Other producer payloads
        # are not fully specified by the guide, but when they include a severity
        # field it must use the same five-value TrustLine vocabulary.
        payload_severity = self.payload.get("severity")
        if "severity" in self.payload and payload_severity not in {
            "critical", "high", "medium", "low", "info"
        }:
            raise ValueError(
                "payload severity must be one of: critical, high, medium, low, info"
            )

        if self.event_type == "finding":
            CommonFinding.model_validate(self.payload)
        return self
