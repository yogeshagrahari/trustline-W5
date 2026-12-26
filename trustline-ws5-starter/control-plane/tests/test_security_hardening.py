"""Security regression tests for WS5 authentication, CORS, input and query safety."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.database_event_store import DatabaseUnavailableError
from app.services.event_store import InMemoryEventStore

TOKEN = "phase8-fake-security-test-token"
EXAMPLES = Path(__file__).parents[1] / "mock_events" / "examples"


def load_finding() -> dict:
    return json.loads((EXAMPLES / "finding_event.json").read_text(encoding="utf-8"))


@pytest.fixture()
def secured_client(monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", TOKEN)
    previous_store = getattr(app.state, "event_store", None)
    app.state.event_store = InMemoryEventStore()
    with TestClient(app) as client:
        yield client
    if previous_store is None:
        app.state._state.pop("event_store", None)
    else:
        app.state.event_store = previous_store


def test_all_contract_api_routes_require_bearer_auth(monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", TOKEN)
    paths = [
        ("GET", "/health"),
        ("POST", "/api/v1/events"),
        ("GET", "/api/v1/findings"),
        ("GET", "/api/v1/artifacts/sha256%3Adeadbeef"),
        ("GET", "/api/v1/packages/" + quote("pkg:pypi/demo@1.0", safe="")),
        ("GET", "/api/v1/graph/blast-radius?component=" + quote("pkg:pypi/demo@1.0", safe="")),
        ("GET", "/api/v1/metrics/summary"),
    ]
    with TestClient(app) as client:
        for method, path in paths:
            response = client.request(method, path, json={} if method == "POST" else None)
            assert response.status_code == 401, (method, path, response.text)
            assert response.headers.get("www-authenticate") == "Bearer"


def test_missing_server_token_fails_closed(monkeypatch):
    monkeypatch.delenv("TRUSTLINE_API_TOKEN", raising=False)
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 503
    assert response.json() == {"detail": "API authentication is not configured"}


def test_authentication_runs_before_invalid_body_details_are_returned(monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", TOKEN)
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/events",
            json={"password": "never-echo-this-value"},
        )
    assert response.status_code == 401
    assert "never-echo-this-value" not in response.text


def test_wrong_auth_scheme_is_rejected(secured_client):
    response = secured_client.get(
        "/api/v1/findings", headers={"Authorization": f"Basic {TOKEN}"}
    )
    assert response.status_code == 401


def test_cors_rejects_origins_when_allowlist_is_empty(secured_client):
    for origin in ("http://localhost:8080", "https://attacker.invalid"):
        rejected = secured_client.options(
            "/api/v1/findings",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        assert rejected.status_code == 400
        assert rejected.headers.get("access-control-allow-origin") is None


def test_security_headers_are_present_on_success_and_auth_failure(secured_client):
    good = secured_client.get("/health", headers={"Authorization": f"Bearer {TOKEN}"})
    bad = secured_client.get("/health")
    for response in (good, bad):
        assert response.headers.get("x-content-type-options") == "nosniff"
        assert response.headers.get("x-frame-options") == "DENY"
        assert response.headers.get("referrer-policy") == "no-referrer"
        assert response.headers.get("cache-control") == "no-store"
        assert response.headers.get("permissions-policy") == (
            "camera=(), microphone=(), geolocation=()"
        )


def test_duplicate_event_replay_cannot_overwrite_original_payload(secured_client):
    event = load_finding()
    headers = {"Authorization": f"Bearer {TOKEN}"}
    first = secured_client.post("/api/v1/events", json=event, headers=headers)
    altered_replay = json.loads(json.dumps(event))
    altered_replay["payload"]["title"] = "Tampered replay title"
    replay = secured_client.post("/api/v1/events", json=altered_replay, headers=headers)

    assert first.status_code == 202
    assert replay.status_code == 202
    assert replay.json()["duplicate"] is True
    stored = app.state.event_store.list_events()
    assert len(stored) == 1
    assert stored[0]["payload"]["title"] == event["payload"]["title"]


def test_sql_injection_strings_are_treated_as_exact_filter_values(secured_client):
    event = load_finding()
    event["payload"]["source"] = "scanner' OR '1'='1"
    headers = {"Authorization": f"Bearer {TOKEN}"}
    accepted = secured_client.post("/api/v1/events", json=event, headers=headers)
    assert accepted.status_code == 202

    exact = secured_client.get(
        "/api/v1/findings",
        params={"source": "scanner' OR '1'='1"},
        headers=headers,
    )
    injected = secured_client.get(
        "/api/v1/findings",
        params={"source": "trivy' OR '1'='1"},
        headers=headers,
    )
    assert exact.status_code == 200 and exact.json()["total"] == 1
    assert injected.status_code == 200 and injected.json()["total"] == 0


def test_sql_injection_like_artifact_and_purl_paths_do_not_bypass_lookup(secured_client):
    headers = {"Authorization": f"Bearer {TOKEN}"}
    hostile_digest = quote("sha256:missing' OR '1'='1", safe="")
    hostile_purl = quote("pkg:pypi/missing' OR '1'='1", safe="")
    artifact = secured_client.get(f"/api/v1/artifacts/{hostile_digest}", headers=headers)
    package = secured_client.get(f"/api/v1/packages/{hostile_purl}", headers=headers)
    assert artifact.status_code == 404
    assert package.status_code == 404


def test_database_read_failure_returns_generic_503(monkeypatch):
    class BrokenRepository:
        def add(self, _event):
            raise DatabaseUnavailableError("postgres://user:secret@db/private")

        def list_events(self):
            raise DatabaseUnavailableError("postgres://user:secret@db/private")

        def health_check(self):
            return False

    monkeypatch.setenv("TRUSTLINE_API_TOKEN", TOKEN)
    previous_store = getattr(app.state, "event_store", None)
    app.state.event_store = BrokenRepository()
    try:
        with TestClient(app) as client:
            response = client.get(
                "/api/v1/findings", headers={"Authorization": f"Bearer {TOKEN}"}
            )
        assert response.status_code == 503
        assert response.json() == {"detail": "Database temporarily unavailable"}
        assert "secret" not in response.text
        assert "postgres://" not in response.text
    finally:
        if previous_store is None:
            app.state._state.pop("event_store", None)
        else:
            app.state.event_store = previous_store


def test_cors_configuration_rejects_wildcard_origin(monkeypatch):
    from app.core.config import get_cors_origins

    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "*")
    with pytest.raises(ValueError, match="explicit origins"):
        get_cors_origins()

