"""API contract tests using the isolated in-memory test adapter."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.event_store import InMemoryEventStore

TOKEN = "phase4-fake-local-token"
EXAMPLES = Path(__file__).parents[1] / "mock_events" / "examples"


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", TOKEN)
    previous_store = getattr(app.state, "event_store", None)
    previous_graph_store = getattr(app.state, "graph_store", None)
    app.state.event_store = InMemoryEventStore()
    with TestClient(app) as test_client:
        yield test_client
    if previous_store is None:
        app.state._state.pop("event_store", None)
    else:
        app.state.event_store = previous_store
    if previous_graph_store is None:
        app.state._state.pop("graph_store", None)
    else:
        app.state.graph_store = previous_graph_store


def load_fixture(filename: str) -> dict:
    return json.loads((EXAMPLES / filename).read_text(encoding="utf-8"))


def auth_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKEN}"}


def test_ingest_valid_finding_returns_202_and_stores_event(client):
    event = load_fixture("finding_event.json")

    response = client.post("/api/v1/events", json=event, headers=auth_headers())

    assert response.status_code == 202
    assert response.json() == {
        "status": "accepted",
        "event_id": event["event_id"],
        "duplicate": False,
    }
    assert len(app.state.event_store.list_events()) == 1


def test_ingest_all_ten_event_types_returns_202(client):
    from mock_events.generator import VALID_FIXTURES, with_fresh_ids

    for filename in VALID_FIXTURES:
        event = with_fresh_ids(load_fixture(filename))
        response = client.post("/api/v1/events", json=event, headers=auth_headers())
        assert response.status_code == 202, (filename, response.text)

    assert len(app.state.event_store.list_events()) == 10


def test_invalid_finding_returns_422_and_is_not_stored(client):
    event = load_fixture("invalid_finding_event.json")

    response = client.post("/api/v1/events", json=event, headers=auth_headers())

    assert response.status_code == 422
    assert response.json()["detail"] == "Request validation failed"
    assert response.json()["errors"]
    assert app.state.event_store.list_events() == []


def test_validation_error_does_not_echo_untrusted_input(client):
    response = client.post(
        "/api/v1/events",
        json={"password": "do-not-echo-this-secret"},
        headers=auth_headers(),
    )

    assert response.status_code == 422
    assert "do-not-echo-this-secret" not in response.text


def test_event_ingestion_rejects_missing_and_invalid_tokens(client):
    event = load_fixture("finding_event.json")

    assert client.post("/api/v1/events", json=event).status_code == 401
    assert client.post(
        "/api/v1/events",
        json=event,
        headers={"Authorization": "Bearer wrong-token"},
    ).status_code == 401


def test_event_ingestion_returns_503_when_token_not_configured(client, monkeypatch):
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "")
    event = load_fixture("finding_event.json")

    response = client.post("/api/v1/events", json=event, headers=auth_headers())

    assert response.status_code == 503


def test_duplicate_event_id_is_accepted_idempotently(client):
    event = load_fixture("finding_event.json")

    first = client.post("/api/v1/events", json=event, headers=auth_headers())
    second = client.post("/api/v1/events", json=event, headers=auth_headers())

    assert first.status_code == 202
    assert second.status_code == 202
    assert second.json()["duplicate"] is True
    assert len(app.state.event_store.list_events()) == 1


def test_findings_endpoint_supports_official_filters(client):
    event = load_fixture("finding_event.json")
    client.post("/api/v1/events", json=event, headers=auth_headers())

    all_findings = client.get("/api/v1/findings", headers=auth_headers())
    high_findings = client.get(
        "/api/v1/findings?severity=high&source=trivy",
        headers=auth_headers(),
    )
    digest = event["payload"]["artifact"]
    artifact_filtered = client.get(
        f"/api/v1/findings?artifact={digest}", headers=auth_headers()
    )
    no_matches = client.get(
        "/api/v1/findings?severity=critical",
        headers=auth_headers(),
    )

    assert all_findings.status_code == 200
    assert all_findings.json()["total"] == 1
    assert high_findings.json()["total"] == 1
    assert artifact_filtered.json()["total"] == 1
    assert no_matches.json()["total"] == 0


def test_findings_rejects_unknown_severity(client):
    response = client.get(
        "/api/v1/findings?severity=urgent",
        headers=auth_headers(),
    )
    assert response.status_code == 422


def test_artifact_endpoint_aggregates_evidence_and_findings(client):
    from mock_events.generator import VALID_FIXTURES, with_fresh_ids

    for filename in VALID_FIXTURES:
        event = with_fresh_ids(load_fixture(filename))
        client.post("/api/v1/events", json=event, headers=auth_headers())

    digest = load_fixture("finding_event.json")["subject"]["id"]
    response = client.get(f"/api/v1/artifacts/{digest}", headers=auth_headers())

    assert response.status_code == 200
    body = response.json()
    assert body["digest"] == digest
    assert len(body["findings"]) == 1
    assert body["evidence"]["sbom_available"] is True
    assert body["evidence"]["signature_event_received"] is True
    assert body["evidence"]["provenance_attestation_received"] is True
    assert body["evidence"]["cryptographic_verification"] == "not_performed_by_ws5_phase4"
    assert "vulnmart-api" in body["workloads"]


def test_artifact_endpoint_returns_404_for_unknown_digest(client):
    response = client.get("/api/v1/artifacts/sha256:not-found", headers=auth_headers())
    assert response.status_code == 404


def test_package_endpoint_finds_package_decision_and_finding(client):
    from mock_events.generator import with_fresh_ids

    package_event = with_fresh_ids(load_fixture("package_decision_event.json"))
    finding_event = with_fresh_ids(load_fixture("finding_event.json"))
    purl = package_event["payload"]["purl"]
    finding_event["payload"]["component"] = purl
    finding_event["subject"] = {"type": "package", "id": purl}

    client.post("/api/v1/events", json=package_event, headers=auth_headers())
    client.post("/api/v1/events", json=finding_event, headers=auth_headers())

    response = client.get(
        f"/api/v1/packages/{quote(purl, safe='')}?include=ignored",
        headers=auth_headers(),
    )

    # Starlette decodes the escaped PURL before the path converter receives it.
    assert response.status_code == 200
    assert response.json()["purl"] == purl
    assert len(response.json()["decisions"]) == 1
    assert len(response.json()["findings"]) == 1


def test_metrics_summary_counts_ingested_events(client):
    from mock_events.generator import VALID_FIXTURES, with_fresh_ids

    for filename in VALID_FIXTURES:
        event = with_fresh_ids(load_fixture(filename))
        client.post("/api/v1/events", json=event, headers=auth_headers())

    response = client.get("/api/v1/metrics/summary", headers=auth_headers())

    assert response.status_code == 200
    body = response.json()
    assert body["total_events"] == 10
    assert body["events_by_type"]["finding"] == 1
    assert body["events_by_type"]["attack_run"] == 1
    assert body["total_findings"] == 1
    assert body["findings_by_severity"]["high"] == 1
    assert body["total_artifacts"] == 1
    assert body["verified_artifacts"] == 1
    assert "does not independently verify" in body["verified_artifacts_note"]
    assert body["package_decisions"] == 1
    assert body["runtime_alerts"] == 1


def test_blast_radius_route_returns_service_unavailable_when_r5_disabled(client):
    response = client.get(
        "/api/v1/graph/blast-radius?component=pkg%3Apypi%2Fexample%401.0.0",
        headers=auth_headers(),
    )
    assert response.status_code == 503


def test_all_query_routes_require_authentication(client):
    paths = [
        "/api/v1/findings",
        "/api/v1/artifacts/sha256:example",
        "/api/v1/packages/pkg:pypi/example@1.0.0",
        "/api/v1/metrics/summary",
        "/api/v1/graph/blast-radius?component=pkg:pypi/example@1.0.0",
    ]
    for path in paths:
        response = client.get(path)
        assert response.status_code == 401, (path, response.status_code)


def test_health_endpoint_still_requires_authentication(client):
    assert client.get("/health").status_code == 401
    response = client.get("/health", headers=auth_headers())
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "control-plane"}


def test_fastapi_openapi_exposes_all_seven_contracted_paths():
    from app.main import app

    paths = app.openapi()["paths"]
    assert set(paths) == {
        "/api/v1/events",
        "/api/v1/findings",
        "/api/v1/artifacts/{digest}",
        "/api/v1/packages/{purl}",
        "/api/v1/graph/blast-radius",
        "/api/v1/metrics/summary",
        "/health",
    }



def test_non_finding_payload_fields_are_preserved(client):
    event = load_fixture("package_decision_event.json")
    event["payload"]["producer_extension"] = {"reason_code": "synthetic-test"}

    response = client.post("/api/v1/events", json=event, headers=auth_headers())

    assert response.status_code == 202
    stored = app.state.event_store.list_events()[0]
    assert stored["payload"]["producer_extension"] == {"reason_code": "synthetic-test"}


def test_unauthenticated_invalid_body_is_rejected_before_validation_details(client):
    response = client.post("/api/v1/events", json={"untrusted": "payload"})

    assert response.status_code == 401
    assert "untrusted" not in response.text


class FakeGraphStore:
    def __init__(self):
        self.projected_events = []

    def project_event(self, event):
        self.projected_events.append(event)

    def blast_radius(self, component):
        return {
            "component": component,
            "status": "found",
            "summary": {
                "affected_builds": 1,
                "affected_artifacts": 1,
                "observed_workloads": 1,
                "admission_allowed_workloads": 0,
            },
            "builds": [{"build_id": "fake-build"}],
            "artifacts": ["sha256:" + "a" * 64],
            "workloads": {"observed": [{"workload": "fake-api"}], "admission_allowed": []},
            "basis": "event-derived graph relationships",
        }

    def health_check(self):
        return True


def test_blast_radius_route_returns_graph_result(client):
    app.state.graph_store = FakeGraphStore()
    purl = "pkg:pypi/urllib3@2.0.0"
    response = client.get(
        "/api/v1/graph/blast-radius?component=" + quote(purl, safe=""),
        headers=auth_headers(),
    )
    assert response.status_code == 200
    assert response.json()["component"] == purl
    assert response.json()["summary"]["affected_builds"] == 1



def test_ingestion_projects_event_when_r5_is_enabled(client, monkeypatch):
    graph_store = FakeGraphStore()
    app.state.graph_store = graph_store
    monkeypatch.setenv("NEO4J_ENABLED", "true")
    event = load_fixture("finding_event.json")
    response = client.post("/api/v1/events", json=event, headers=auth_headers())
    assert response.status_code == 202
    assert len(graph_store.projected_events) == 1
    assert graph_store.projected_events[0]["event_id"] == event["event_id"]


def test_ingestion_persists_event_and_returns_503_when_r5_projection_fails(client, monkeypatch):
    monkeypatch.setenv("NEO4J_ENABLED", "true")
    event = load_fixture("finding_event.json")
    response = client.post("/api/v1/events", json=event, headers=auth_headers())
    assert response.status_code == 503
    assert "Retry the same event_id" in response.json()["detail"]
    # PostgreSQL/in-memory primary event persistence happens before projection.
    assert len(app.state.event_store.list_events()) == 1
