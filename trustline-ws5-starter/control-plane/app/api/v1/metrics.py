"""Security summary metrics derived from accepted event envelopes."""

from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends

from app.api.v1.dependencies import get_event_store
from app.core.security import require_api_token

router = APIRouter(
    prefix="/api/v1/metrics",
    tags=["metrics"],
    dependencies=[Depends(require_api_token)],
)


@router.get("/summary", summary="Get security summary metrics")
def get_metrics_summary(
    store = Depends(get_event_store),
) -> dict[str, Any]:
    """Return event counts and an explicitly presence-based artifact evidence metric."""
    events = store.list_events()
    findings = [event for event in events if event.get("event_type") == "finding"]
    severity_counts = Counter(
        (event.get("payload") or {}).get("severity") for event in findings
    )
    event_type_counts = Counter(event.get("event_type") for event in events)

    artifact_events: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        subject = event.get("subject") or {}
        payload = event.get("payload") or {}
        digest = None
        if subject.get("type") == "artifact":
            digest = subject.get("id")
        elif isinstance(payload.get("image_digest"), str):
            digest = payload["image_digest"]
        elif isinstance(payload.get("artifact"), str):
            digest = payload["artifact"]
        if digest:
            artifact_events.setdefault(digest, []).append(event)

    evidence_complete = 0
    for related in artifact_events.values():
        has_sbom = any(event.get("event_type") == "sbom_published" for event in related)
        has_signature = any(event.get("event_type") == "artifact_signed" for event in related)
        has_provenance = any(
            event.get("event_type") == "attestation_published"
            and (event.get("payload") or {}).get("attestation_type") == "slsa-provenance-v1"
            for event in related
        )
        if has_sbom and has_signature and has_provenance:
            evidence_complete += 1

    return {
        "total_events": len(events),
        "events_by_type": dict(sorted(event_type_counts.items())),
        "total_findings": len(findings),
        "findings_by_severity": {
            severity: severity_counts.get(severity, 0)
            for severity in ("critical", "high", "medium", "low", "info")
        },
        "critical_and_high_findings": severity_counts.get("critical", 0)
        + severity_counts.get("high", 0),
        "total_artifacts": len(artifact_events),
        "verified_artifacts": evidence_complete,
        "verified_artifacts_note": (
            "Presence-based indicator: SBOM, signature and SLSA provenance events were received. "
            "WS5 Phase 4 does not independently verify cryptographic signatures or attestations."
        ),
        "package_decisions": sum(event.get("event_type") == "package_decision" for event in events),
        "runtime_alerts": sum(event.get("event_type") == "runtime_alert" for event in events),
        "policy_decisions": sum(event.get("event_type") == "policy_decision" for event in events),
        "response_actions": sum(event.get("event_type") == "response_action" for event in events),
        "attack_runs": sum(event.get("event_type") == "attack_run" for event in events),
    }
