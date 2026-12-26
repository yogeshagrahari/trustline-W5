"""FastAPI application entry point for TrustLine WS5."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api.v1 import artifacts, events, findings, graph, metrics, packages
from app.api.v1.dependencies import get_event_store
from app.core.config import get_cors_origins
from app.core.security import require_api_token
from app.schemas.responses import HealthResponse
from app.services.database_event_store import DatabaseUnavailableError
from app.services.neo4j_graph_store import Neo4jUnavailableError

@asynccontextmanager
async def lifespan(application: FastAPI):
    """Release optional shared database drivers when the API process stops."""
    yield
    graph_store = getattr(application.state, "graph_store", None)
    if graph_store is not None and hasattr(graph_store, "close"):
        graph_store.close()
    engine = getattr(application.state, "engine", None)
    if engine is not None:
        engine.dispose()


app = FastAPI(
    title="TrustLine Control Plane API",
    version="1.0.0",
    description=(
        "Central security event ingestion and intelligence API for TrustLine. "
        "PostgreSQL is the default runtime event store; Neo4j is an optional "
        "Tier 2 R5 projection."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Apply conservative response headers to API and error responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    return response


# No in-memory store is installed here. get_event_store() lazily creates the
# configured SQLAlchemy/PostgreSQL repository for normal application requests.
# Automated tests explicitly inject isolated repositories into app.state.


@app.exception_handler(RequestValidationError)
async def request_validation_error_handler(
    _request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return safe 422 details without echoing untrusted request values."""
    errors = [
        {
            "loc": list(error.get("loc", ())),
            "msg": error.get("msg", "Invalid value"),
            "type": error.get("type", "validation_error"),
        }
        for error in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={"detail": "Request validation failed", "errors": errors},
    )


@app.exception_handler(DatabaseUnavailableError)
async def database_unavailable_error_handler(
    _request: Request, _exc: DatabaseUnavailableError
) -> JSONResponse:
    """Return a generic service error without leaking connection details."""
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Database temporarily unavailable"},
    )


@app.exception_handler(Neo4jUnavailableError)
async def neo4j_unavailable_error_handler(
    _request: Request, _exc: Neo4jUnavailableError
) -> JSONResponse:
    """Return a generic graph dependency error without connection details."""
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Neo4j graph service is temporarily unavailable"},
    )


app.include_router(events.router)
app.include_router(findings.router)
app.include_router(artifacts.router)
app.include_router(packages.router)
app.include_router(metrics.router)
app.include_router(graph.router)


@app.get(
    "/health",
    tags=["health"],
    response_model=HealthResponse,
    dependencies=[Depends(require_api_token)],
    responses={503: {"description": "PostgreSQL is not ready."}},
)
async def health_check(store=Depends(get_event_store)) -> JSONResponse | HealthResponse:
    """Return readiness only when the event store can complete a health query."""
    if not store.health_check():
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "unavailable",
                "service": "control-plane",
                "dependency": "postgres",
            },
        )
    return HealthResponse()

