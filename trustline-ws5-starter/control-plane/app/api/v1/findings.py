"""Finding query endpoint and supported filters."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query

from app.api.v1.dependencies import get_event_store
from app.core.security import require_api_token

router = APIRouter(
    prefix="/api/v1/findings",
    tags=["findings"],
    dependencies=[Depends(require_api_token)],
)


@router.get("", summary="List findings with supported filters")
def list_findings(
    severity: Literal["critical", "high", "medium", "low", "info"] | None = Query(default=None),
    artifact: str | None = Query(default=None),
    source: str | None = Query(default=None),
    store = Depends(get_event_store),
) -> dict[str, Any]:
    """List common findings, filtering by the official Section 5.7 parameters."""
    items: list[dict[str, Any]] = []
    for event in store.list_events():
        if event.get("event_type") != "finding":
            continue
        finding = event.get("payload", {})
        if severity is not None and finding.get("severity") != severity:
            continue
        if artifact is not None and finding.get("artifact") != artifact:
            continue
        if source is not None and finding.get("source") != source:
            continue
        items.append(finding)

    return {"items": items, "total": len(items)}
