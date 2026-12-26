"""Environment-based configuration for the WS5 Control Plane."""

from __future__ import annotations

import os


def get_api_token() -> str:
    """Return the configured API token; never provide an insecure default."""
    return os.getenv("TRUSTLINE_API_TOKEN", "").strip()


def get_cors_origins() -> list[str]:
    """Read explicitly allowed browser origins for API consumers."""
    raw_origins = os.getenv(
        "CORS_ALLOWED_ORIGINS",
        "",
    )
    origins = [origin.strip() for origin in raw_origins.split(",") if origin.strip()]
    if "*" in origins:
        raise ValueError(
            "CORS_ALLOWED_ORIGINS must list explicit origins; wildcard '*' is not allowed"
        )
    return origins



def is_neo4j_enabled() -> bool:
    """Neo4j stays opt-in so the Tier 1 Control Plane starts independently."""
    return os.getenv("NEO4J_ENABLED", "false").strip().lower() in {"1", "true", "yes"}
