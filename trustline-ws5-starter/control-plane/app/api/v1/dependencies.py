"""Shared repository dependency used by every API route."""

from typing import Protocol, Any

from fastapi import Request


class EventRepository(Protocol):
    """Small interface implemented by PostgreSQL and in-memory test stores."""

    def add(self, event: dict[str, Any]) -> bool: ...
    def list_events(self) -> list[dict[str, Any]]: ...
    def health_check(self) -> bool: ...


def get_event_store(request: Request) -> EventRepository:
    """Return the configured repository, creating the PostgreSQL adapter lazily."""
    repository = getattr(request.app.state, "event_store", None)
    if repository is None:
        # Delay importing/constructing the PostgreSQL driver until the first API
        # operation. This keeps module imports and unit tests independent of a DB.
        from app.database.session import get_engine, make_session_factory
        from app.services.database_event_store import SQLAlchemyEventStore

        engine = get_engine()
        request.app.state.engine = engine
        request.app.state.session_factory = make_session_factory(engine)
        repository = SQLAlchemyEventStore(request.app.state.session_factory)
        request.app.state.event_store = repository
    return repository



def get_graph_store(request: Request):
    """Return an injected graph store or lazily create the configured Neo4j adapter."""
    repository = getattr(request.app.state, "graph_store", None)
    if repository is not None:
        return repository
    from app.services.neo4j_graph_store import Neo4jGraphStore

    repository = Neo4jGraphStore.from_env()
    request.app.state.graph_store = repository
    return repository
