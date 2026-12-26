"""Security event ingestion endpoint."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from app.api.v1.dependencies import get_event_store, get_graph_store
from app.core.config import is_neo4j_enabled
from app.core.security import require_api_token
from app.schemas.contracts import CommonEventEnvelope
from app.schemas.responses import EventAcceptedResponse
from app.services.neo4j_graph_store import Neo4jUnavailableError

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/events",
    tags=["events"],
    dependencies=[Depends(require_api_token)],
)


@router.post(
    "",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=EventAcceptedResponse,
    summary="Ingest one common event envelope",
    description=(
        "Validates the Section 5.6 envelope and the Section 5.5 payload when "
        "event_type is finding. Other event payload fields are preserved until "
        "their producer contracts are finalized."
    ),
    responses={
        401: {"description": "Missing or invalid Bearer token."},
        422: {"description": "Event does not match the shared event contract."},
        503: {"description": "Authentication is not configured, PostgreSQL is unavailable, or enabled Neo4j projection needs a retry."},
    },
)
async def ingest_event(
    event: CommonEventEnvelope,
    request: Request,
    store=Depends(get_event_store),
) -> EventAcceptedResponse:
    """Validate and accept one event, returning 202 for new or duplicate IDs."""
    # The typed body publishes the exact Pydantic contract in /openapi.json.
    # model_dump retains arbitrary non-finding payload fields while converting
    # UUID and datetime values into JSON-compatible representations.
    event_data = event.model_dump(mode="json")
    accepted_new = store.add(event_data)

    # Neo4j is Tier 2 and opt-in. PostgreSQL remains the source of truth. When
    # R5 is enabled, a retry of the same event_id safely completes a failed
    # projection because all graph writes use MERGE.
    if is_neo4j_enabled():
        try:
            graph_store = get_graph_store(request)
            graph_store.project_event(event_data)
        except Neo4jUnavailableError as exc:
            logger.warning(
                "Neo4j projection pending for event_id=%s", event.event_id
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Event is persisted in the primary event store, but graph "
                    "projection is temporarily unavailable. Retry the same "
                    "event_id to complete projection."
                ),
            ) from exc

    return EventAcceptedResponse(
        status="accepted",
        event_id=event.event_id,
        duplicate=not accepted_new,
    )
