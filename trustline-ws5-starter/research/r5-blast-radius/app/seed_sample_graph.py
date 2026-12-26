"""Load the deterministic, harmless R5 sample graph fixture into Neo4j."""

from __future__ import annotations

import json
from pathlib import Path

from app.services.neo4j_graph_store import Neo4jGraphStore

FIXTURE = Path(__file__).parents[1] / "fixtures" / "sample_graph_events.json"


def main() -> None:
    events = json.loads(FIXTURE.read_text(encoding="utf-8"))
    graph = Neo4jGraphStore.from_env()
    try:
        for event in events:
            graph.project_event(event)
        print(f"Projected {len(events)} sample events into Neo4j (idempotent MERGE).")
        print("Package: pkg:pypi/urllib3@2.0.0")
        print("Query: GET /api/v1/graph/blast-radius?component=pkg:pypi/urllib3@2.0.0")
    finally:
        graph.close()


if __name__ == "__main__":
    main()
