from fastapi.testclient import TestClient

from app.main import app
from app.services.event_store import InMemoryEventStore


def test_health_rejects_missing_token(monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "local-test-token")
    monkeypatch.setattr(app.state, "event_store", InMemoryEventStore(), raising=False)
    client = TestClient(app)

    response = client.get("/health")

    assert response.status_code == 401


def test_health_accepts_valid_bearer_token(monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "local-test-token")
    monkeypatch.setattr(app.state, "event_store", InMemoryEventStore(), raising=False)
    client = TestClient(app)

    response = client.get(
        "/health",
        headers={"Authorization": "Bearer local-test-token"},
    )

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "control-plane"}


def test_health_rejects_invalid_bearer_token(monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "local-test-token")
    monkeypatch.setattr(app.state, "event_store", InMemoryEventStore(), raising=False)
    client = TestClient(app)

    response = client.get(
        "/health",
        headers={"Authorization": "Bearer wrong-token"},
    )

    assert response.status_code == 401
