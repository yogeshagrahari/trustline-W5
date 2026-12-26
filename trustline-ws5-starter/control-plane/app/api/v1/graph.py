"""R5 Neo4j blast-radius API (Tier 2 research)."""

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.api.v1.dependencies import get_graph_store
from app.core.security import require_api_token
from app.services.neo4j_graph_store import Neo4jUnavailableError

router = APIRouter(
    prefix="/api/v1/graph",
    tags=["graph"],
    dependencies=[Depends(require_api_token)],
)


@router.get(
    "/blast-radius",
    summary="Find potentially affected builds, images and workloads",
    responses={
        401: {"description": "Missing or invalid Bearer token."},
        422: {"description": "The component must be a versioned package URL."},
        503: {"description": "Neo4j is disabled or temporarily unavailable."},
    },
)
def get_blast_radius(
    component: str = Query(min_length=1, pattern=r"^pkg:"),
    graph_store=Depends(get_graph_store),
) -> dict:
    """Return a blast-radius result for an exact package URL version."""
    try:
        return graph_store.blast_radius(component)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Neo4jUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Neo4j graph service is temporarily unavailable",
        ) from exc

