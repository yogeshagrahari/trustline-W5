"""Ensure FastAPI's own request parsing errors do not echo user input."""

from fastapi.testclient import TestClient

from app.main import app
from app.services.event_store import InMemoryEventStore


def test_non_object_event_body_returns_safe_422(monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "local-test-token")
    monkeypatch.setattr(app.state, "event_store", InMemoryEventStore(), raising=False)
    response = TestClient(app).post(
        "/api/v1/events",
        json=[{"sensitive": "never-echo-this"}],
        headers={"Authorization": "Bearer local-test-token"},
    )

    assert response.status_code == 422
    assert "never-echo-this" not in response.text
    assert response.json()["detail"] == "Request validation failed"
