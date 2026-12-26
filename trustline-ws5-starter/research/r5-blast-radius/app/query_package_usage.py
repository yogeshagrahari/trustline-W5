"""CLI: list builds whose produced artifact is linked to a package on a UTC date."""

from __future__ import annotations

import argparse
import json
from datetime import date

from app.services.neo4j_graph_store import Neo4jGraphStore


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", required=True, help="Versioned package URL, e.g. pkg:pypi/urllib3@2.0.0")
    parser.add_argument("--date", required=True, type=date.fromisoformat, help="UTC date in YYYY-MM-DD format")
    args = parser.parse_args()

    graph = Neo4jGraphStore.from_env()
    try:
        result = graph.package_builds_on_date(args.component, args.date)
        print(json.dumps({
            "component": args.component,
            "used_on_utc_date": args.date.isoformat(),
            "build_count": len(result),
            "builds": result,
            "basis": "event-derived graph relationships",
        }, indent=2, default=str))
    finally:
        graph.close()


if __name__ == "__main__":
    main()
