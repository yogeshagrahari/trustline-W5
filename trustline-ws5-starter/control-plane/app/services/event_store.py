"""In-memory event repository used as a lightweight test adapter.

The repository interface is intentionally small so the storage implementation can
be replaced without changing the API routes.
"""

from __future__ import annotations

from copy import deepcopy
from threading import RLock
from typing import Any


class InMemoryEventStore:
    """Thread-safe, process-local storage for accepted event envelopes.

    This adapter is intended for unit tests only. Production requests use the
    PostgreSQL-backed SQLAlchemyEventStore.
    """

    def __init__(self) -> None:
        self._events: dict[str, dict[str, Any]] = {}
        self._lock = RLock()

    def add(self, event: dict[str, Any]) -> bool:
        """Store an event once. Return False when its event_id already exists."""
        event_id = str(event["event_id"])
        with self._lock:
            if event_id in self._events:
                return False
            self._events[event_id] = deepcopy(event)
            return True

    def list_events(self) -> list[dict[str, Any]]:
        """Return a defensive copy so route code cannot mutate stored data."""
        with self._lock:
            return deepcopy(list(self._events.values()))

    def health_check(self) -> bool:
        """The in-memory adapter is always available; used in isolated tests."""
        return True

    def clear(self) -> None:
        """Clear all events; intended for isolated automated tests."""
        with self._lock:
            self._events.clear()
