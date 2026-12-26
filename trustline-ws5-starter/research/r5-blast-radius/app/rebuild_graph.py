"""Replay PostgreSQL event history into Neo4j after downtime or a graph reset."""

from __future__ import annotations

from app.database.session import get_engine, make_session_factory
from app.services.database_event_store import SQLAlchemyEventStore
from app.services.neo4j_graph_store import Neo4jGraphStore


def main() -> None:
    engine = get_engine()
    event_store = SQLAlchemyEventStore(make_session_factory(engine))
    graph = Neo4jGraphStore.from_env()
    try:
        events = event_store.list_events()
        projected = 0
        for event in events:
            graph.project_event(event)
            projected += 1
        print(f"Replayed {projected} PostgreSQL events into Neo4j.")
        print("The operation is idempotent and does not delete existing graph nodes.")
    finally:
        graph.close()
        engine.dispose()


if __name__ == "__main__":
    main()
