"""SQLite-backed repository tests; live PostgreSQL integration must be run on the lab machine."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models import (
    Artifact, ArtifactSignature, AttackRun, AttestationRecord, Base, BuildRecord,
    CommitRecord, FindingVulnerability, Package, PackageDecision, PolicyDecision,
    ResponseAction, RuntimeAlert, SbomPublication, SecurityEvent,
    SecurityFinding, Vulnerability,
)
from app.services.database_event_store import SQLAlchemyEventStore

EXAMPLES = Path(__file__).parents[1] / "mock_events" / "examples"


def fixture_event(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


@pytest.fixture()
def repository():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(dbapi_connection, _record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    store = SQLAlchemyEventStore(factory)
    yield store, factory
    Base.metadata.drop_all(engine)
    engine.dispose()


def test_all_ten_event_types_are_persisted_and_rehydrated(repository):
    from mock_events.generator import VALID_FIXTURES, with_fresh_ids

    store, factory = repository
    for filename in VALID_FIXTURES:
        assert store.add(with_fresh_ids(fixture_event(filename))) is True

    events = store.list_events()
    assert len(events) == 10
    assert {row["event_type"] for row in events} == {
        "finding", "package_decision", "build_completed", "sbom_published",
        "attestation_published", "artifact_signed", "policy_decision",
        "runtime_alert", "response_action", "attack_run",
    }

    with factory() as session:
        assert session.scalar(select(func.count()).select_from(SecurityEvent)) == 10
        assert session.scalar(select(func.count()).select_from(SecurityFinding)) == 1
        assert session.scalar(select(func.count()).select_from(PackageDecision)) == 1
        assert session.scalar(select(func.count()).select_from(BuildRecord)) == 1
        assert session.scalar(select(func.count()).select_from(SbomPublication)) == 1
        assert session.scalar(select(func.count()).select_from(AttestationRecord)) == 1
        assert session.scalar(select(func.count()).select_from(ArtifactSignature)) == 1
        assert session.scalar(select(func.count()).select_from(PolicyDecision)) == 1
        assert session.scalar(select(func.count()).select_from(RuntimeAlert)) == 1
        assert session.scalar(select(func.count()).select_from(ResponseAction)) == 1
        assert session.scalar(select(func.count()).select_from(AttackRun)) == 1


def test_original_payload_is_preserved_and_cves_normalized(repository):
    store, factory = repository
    event = fixture_event("finding_event.json")
    event["payload"]["custom_evidence"] = {"kept": True, "source": "synthetic"}

    assert store.add(event) is True
    returned = store.list_events()[0]
    assert returned["payload"]["custom_evidence"] == {"kept": True, "source": "synthetic"}

    with factory() as session:
        assert session.scalar(select(func.count()).select_from(Vulnerability)) == 1
        assert session.scalar(select(func.count()).select_from(FindingVulnerability)) == 1


def test_duplicate_event_id_is_idempotent(repository):
    store, factory = repository
    event = fixture_event("finding_event.json")

    assert store.add(event) is True
    assert store.add(event) is False
    assert len(store.list_events()) == 1
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(SecurityFinding)) == 1


def test_database_health_check(repository):
    store, _factory = repository
    assert store.health_check() is True


def test_artifact_package_and_commit_references_created(repository):
    store, factory = repository
    event = fixture_event("finding_event.json")
    assert store.add(event) is True

    with factory() as session:
        assert session.get(Artifact, event["payload"]["artifact"]) is not None
        assert session.get(Package, event["payload"]["component"]) is not None
        assert session.get(CommitRecord, event["payload"]["commit"]) is not None


def test_clear_removes_rows_for_test_isolation(repository):
    store, factory = repository
    assert store.add(fixture_event("finding_event.json")) is True
    store.clear()
    assert store.list_events() == []
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(SecurityEvent)) == 0


def test_events_survive_repository_recreation(tmp_path):
    database_path = tmp_path / "trustline-persistence.sqlite3"
    url = f"sqlite+pysqlite:///{database_path}"
    first_engine = create_engine(url)
    Base.metadata.create_all(first_engine)
    first_store = SQLAlchemyEventStore(sessionmaker(bind=first_engine, expire_on_commit=False))
    event = fixture_event("finding_event.json")

    assert first_store.add(event) is True
    first_engine.dispose()

    second_engine = create_engine(url)
    second_store = SQLAlchemyEventStore(sessionmaker(bind=second_engine, expire_on_commit=False))
    assert len(second_store.list_events()) == 1
    assert second_store.list_events()[0]["event_id"] == event["event_id"]
    second_engine.dispose()


def test_api_can_use_sqlalchemy_repository(repository, monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app

    store, _factory = repository
    previous_store = getattr(app.state, "event_store", None)
    app.state.event_store = store
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "phase5-database-test-token")
    headers = {"Authorization": "Bearer phase5-database-test-token"}
    try:
        with TestClient(app) as client:
            event = fixture_event("finding_event.json")
            response = client.post("/api/v1/events", json=event, headers=headers)
            assert response.status_code == 202
            findings = client.get("/api/v1/findings?severity=high", headers=headers)
            assert findings.status_code == 200
            assert findings.json()["total"] == 1
            health = client.get("/health", headers=headers)
            assert health.status_code == 200
    finally:
        if previous_store is None:
            app.state._state.pop("event_store", None)
        else:
            app.state.event_store = previous_store


def test_api_queries_aggregate_events_from_database(repository, monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    from mock_events.generator import VALID_FIXTURES, with_fresh_ids

    store, _factory = repository
    previous_store = getattr(app.state, "event_store", None)
    app.state.event_store = store
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "phase5-query-token")
    headers = {"Authorization": "Bearer phase5-query-token"}
    try:
        with TestClient(app) as client:
            events = [with_fresh_ids(fixture_event(name)) for name in VALID_FIXTURES]
            for event in events:
                response = client.post("/api/v1/events", json=event, headers=headers)
                assert response.status_code == 202

            digest = events[0]["subject"]["id"]
            purl = next(event["payload"]["purl"] for event in events if event["event_type"] == "package_decision")
            assert client.get(f"/api/v1/artifacts/{digest}", headers=headers).status_code == 200
            assert client.get(f"/api/v1/packages/{purl}", headers=headers).status_code == 200
            metrics = client.get("/api/v1/metrics/summary", headers=headers)
            assert metrics.status_code == 200
            assert metrics.json()["total_events"] == 10
    finally:
        if previous_store is None:
            app.state._state.pop("event_store", None)
        else:
            app.state.event_store = previous_store


def test_database_readiness_failure_returns_safe_503(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app

    class UnhealthyRepository:
        def health_check(self):
            return False

        def add(self, _event):
            raise AssertionError("Not used by health endpoint")

        def list_events(self):
            return []

    previous_store = getattr(app.state, "event_store", None)
    app.state.event_store = UnhealthyRepository()
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "phase5-health-token")
    try:
        with TestClient(app) as client:
            response = client.get(
                "/health", headers={"Authorization": "Bearer phase5-health-token"}
            )
        assert response.status_code == 503
        assert response.json() == {
            "status": "unavailable",
            "service": "control-plane",
            "dependency": "postgres",
        }
    finally:
        if previous_store is None:
            app.state._state.pop("event_store", None)
        else:
            app.state.event_store = previous_store


def test_database_write_failure_returns_generic_503(monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    from app.services.database_event_store import DatabaseUnavailableError

    class FailingRepository:
        def add(self, _event):
            raise DatabaseUnavailableError("postgresql://sensitive-connection-string")

        def list_events(self):
            raise DatabaseUnavailableError("postgresql://sensitive-connection-string")

        def health_check(self):
            return False

    previous_store = getattr(app.state, "event_store", None)
    app.state.event_store = FailingRepository()
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "phase5-safe-error-token")
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/events",
                json=fixture_event("finding_event.json"),
                headers={"Authorization": "Bearer phase5-safe-error-token"},
            )
        assert response.status_code == 503
        assert response.json() == {"detail": "Database temporarily unavailable"}
        assert "sensitive-connection-string" not in response.text
    finally:
        if previous_store is None:
            app.state._state.pop("event_store", None)
        else:
            app.state.event_store = previous_store


def test_runtime_app_defaults_to_sqlalchemy_repository(monkeypatch, tmp_path):
    """Normal runtime requests must use SQLAlchemy, not the test-only memory adapter."""
    from fastapi.testclient import TestClient
    from app.database import session as database_session
    from app.main import app
    from app.services.database_event_store import SQLAlchemyEventStore
    from app.services.event_store import InMemoryEventStore

    database_path = tmp_path / "runtime-default.sqlite3"
    engine = create_engine(
        f"sqlite+pysqlite:///{database_path}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    monkeypatch.setattr(database_session, "get_engine", lambda: engine)
    monkeypatch.setenv("TRUSTLINE_API_TOKEN", "phase7-runtime-default-token")

    previous_store = getattr(app.state, "event_store", None)
    previous_engine = getattr(app.state, "engine", None)
    app.state._state.pop("event_store", None)
    app.state._state.pop("engine", None)
    headers = {"Authorization": "Bearer phase7-runtime-default-token"}
    try:
        with TestClient(app) as client:
            event = fixture_event("finding_event.json")
            accepted = client.post("/api/v1/events", json=event, headers=headers)
            assert accepted.status_code == 202
            assert isinstance(app.state.event_store, SQLAlchemyEventStore)
            assert not isinstance(app.state.event_store, InMemoryEventStore)

            health = client.get("/health", headers=headers)
            findings = client.get("/api/v1/findings", headers=headers)
            assert health.status_code == 200
            assert findings.status_code == 200
            assert findings.json()["total"] == 1
    finally:
        app.state._state.pop("event_store", None)
        app.state._state.pop("engine", None)
        if previous_store is not None:
            app.state.event_store = previous_store
        if previous_engine is not None:
            app.state.engine = previous_engine
        engine.dispose()


def test_replayed_event_id_with_modified_payload_does_not_overwrite(repository):
    from copy import deepcopy

    store, _factory = repository
    original = fixture_event("finding_event.json")
    altered = deepcopy(original)
    altered["payload"]["title"] = "Modified replay payload"

    assert store.add(original) is True
    assert store.add(altered) is False
    persisted = store.list_events()
    assert len(persisted) == 1
    assert persisted[0]["payload"]["title"] == original["payload"]["title"]


def test_sql_injection_like_strings_are_persisted_as_data(repository):
    store, factory = repository
    event = fixture_event("finding_event.json")
    hostile_source = "scanner' OR 1=1 --"
    hostile_title = "quoted title'; DROP TABLE security_events; --"
    event["payload"]["source"] = hostile_source
    event["payload"]["title"] = hostile_title

    assert store.add(event) is True
    persisted = store.list_events()
    assert len(persisted) == 1
    assert persisted[0]["payload"]["source"] == hostile_source
    assert persisted[0]["payload"]["title"] == hostile_title

    # A follow-up read proves that the hostile-looking text did not alter schema.
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(SecurityEvent)) == 1


def test_failed_normalized_write_rolls_back_the_event_envelope(repository):
    from copy import deepcopy
    from uuid import uuid4

    from sqlalchemy.exc import IntegrityError

    store, factory = repository
    original = fixture_event("finding_event.json")
    assert store.add(original) is True

    conflicting = deepcopy(original)
    conflicting["event_id"] = str(uuid4())
    conflicting["payload"]["title"] = "Different event with duplicate finding UUID"

    with pytest.raises(IntegrityError):
        store.add(conflicting)

    # The SecurityEvent insert and normalized finding insert are one transaction.
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(SecurityEvent)) == 1
        assert session.scalar(select(func.count()).select_from(SecurityFinding)) == 1
