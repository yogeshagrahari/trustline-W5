"""Package security information query endpoint."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.v1.dependencies import get_event_store
from app.core.security import require_api_token

router = APIRouter(
    prefix="/api/v1/packages",
    tags=["packages"],
    dependencies=[Depends(require_api_token)],
)


def _event_refers_to_package(event: dict[str, Any], purl: str) -> bool:
    subject = event.get("subject") or {}
    payload = event.get("payload") or {}
    return (
        (subject.get("type") == "package" and subject.get("id") == purl)
        or payload.get("purl") == purl
        or payload.get("target_purl") == purl
        or payload.get("component") == purl
    )


@router.get("/{purl:path}", summary="Get decisions and findings for a package")
def get_package(
    purl: str,
    store = Depends(get_event_store),
) -> dict[str, Any]:
    """Aggregate package findings and decision events by package URL."""
    if not purl.strip():
        raise HTTPException(status_code=422, detail="purl must not be empty")

    related = [event for event in store.list_events() if _event_refers_to_package(event, purl)]
    if not related:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Package not found")

    findings = [event["payload"] for event in related if event.get("event_type") == "finding"]
    decisions = [
        {"event_type": event.get("event_type"), "payload": event.get("payload", {})}
        for event in related
        if event.get("event_type") in {"package_decision", "response_action"}
    ]
    return {
        "purl": purl,
        "findings": findings,
        "decisions": decisions,
        "source_events": related,
    }
