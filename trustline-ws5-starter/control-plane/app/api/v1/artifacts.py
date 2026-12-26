"""Artifact security information query endpoint."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.v1.dependencies import get_event_store
from app.core.security import require_api_token

router = APIRouter(
    prefix="/api/v1/artifacts",
    tags=["artifacts"],
    dependencies=[Depends(require_api_token)],
)


def _event_refers_to_artifact(event: dict[str, Any], digest: str) -> bool:
    subject = event.get("subject") or {}
    payload = event.get("payload") or {}
    return (
        (subject.get("type") == "artifact" and subject.get("id") == digest)
        or payload.get("artifact") == digest
        or payload.get("image_digest") == digest
    )


@router.get("/{digest:path}", summary="Get security information for an image digest")
def get_artifact(
    digest: str,
    store = Depends(get_event_store),
) -> dict[str, Any]:
    """Aggregate event information for one artifact digest."""
    if not digest.strip():
        raise HTTPException(status_code=422, detail="digest must not be empty")

    related = [event for event in store.list_events() if _event_refers_to_artifact(event, digest)]
    if not related:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found")

    findings = [event["payload"] for event in related if event.get("event_type") == "finding"]
    sbom_available = any(event.get("event_type") == "sbom_published" for event in related)
    signature_present = any(event.get("event_type") == "artifact_signed" for event in related)
    attestations = [
        event.get("payload", {})
        for event in related
        if event.get("event_type") == "attestation_published"
    ]
    provenance_present = any(
        attestation.get("attestation_type") == "slsa-provenance-v1"
        for attestation in attestations
    )
    policy_decisions = [
        event.get("payload", {})
        for event in related
        if event.get("event_type") == "policy_decision"
    ]
    runtime_alerts = [
        event.get("payload", {})
        for event in related
        if event.get("event_type") == "runtime_alert"
    ]
    workloads = sorted(
        {
            payload["workload"]
            for event in related
            for payload in [event.get("payload") or {}]
            if isinstance(payload.get("workload"), str) and payload["workload"].strip()
        }
    )

    return {
        "digest": digest,
        "findings": findings,
        "evidence": {
            "sbom_available": sbom_available,
            "signature_event_received": signature_present,
            "provenance_attestation_received": provenance_present,
            "attestations": attestations,
            "cryptographic_verification": "not_performed_by_ws5_phase4",
        },
        "policy_decisions": policy_decisions,
        "runtime_alerts": runtime_alerts,
        "workloads": workloads,
        "source_events": related,
    }
