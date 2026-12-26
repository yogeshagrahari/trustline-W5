"""Deterministic tests for R5 graph projection and query composition."""

from __future__ import annotations

from datetime import date

import pytest

from app.services.neo4j_graph_store import (
    ARTIFACTS_QUERY,
    BUILDS_ON_DATE_QUERY,
    BUILDS_QUERY,
    LINK_BUILD_ARTIFACT_QUERY,
    LINK_BUILD_COMMIT_QUERY,
    LINK_OBSERVED_WORKLOAD_QUERY,
    LINK_PACKAGE_ARTIFACT_QUERY,
    LINK_POLICY_WORKLOAD_QUERY,
    PACKAGE_QUERY,
    POLICY_WORKLOADS_QUERY,
    OBSERVED_WORKLOADS_QUERY,
    Neo4jGraphStore,
    Neo4jUnavailableError,
    parse_package_url,
)


class FakeRecord(dict):
    def data(self):
        return dict(self)


class FakeDriver:
    def __init__(self, responses=None, fail=False):
        self.responses = responses or {}
        self.fail = fail
        self.calls = []
        self.closed = False

    def execute_query(self, query, *, parameters_=None, database_=None):
        if self.fail:
            raise RuntimeError("simulated Bolt outage")
        params = parameters_ or {}
        self.calls.append((query, params, database_))
        records = self.responses.get(query, [])
        return [FakeRecord(row) for row in records], object(), []

    def verify_connectivity(self):
        if self.fail:
            raise RuntimeError("simulated connectivity outage")

    def close(self):
        self.closed = True


def sample_event(event_type, subject, payload, event_id="30000000-0000-4000-8000-000000000001"):
    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "event_type": event_type,
        "timestamp": "2026-12-23T06:00:00Z",
        "producer": "ws3-pipeline",
        "subject": subject,
        "payload": payload,
    }


def test_parse_versioned_purl_keeps_exact_original_identity():
    purl = "pkg:npm/%40scope/lodash@4.17.20?arch=x64"
    parsed = parse_package_url(purl)
    assert parsed == {
        "package_key": "pkg:npm/%40scope/lodash",
        "ecosystem": "npm",
        "package_name": "lodash",
        "version": "4.17.20",
    }


@pytest.mark.parametrize("value", ["", "requests", "pkg:pypi/requests", "pkg:/name@1.0"])
def test_parse_package_url_rejects_unversioned_or_invalid_purl(value):
    assert parse_package_url(value) is None


def test_finding_projection_links_package_version_to_artifact_with_parameters():
    driver = FakeDriver()
    store = Neo4jGraphStore(driver)
    purl = "pkg:pypi/urllib3@2.0.0"
    digest = "sha256:" + "a" * 64
    event = sample_event(
        "finding",
        {"type": "artifact", "id": digest},
        {"component": purl, "artifact": digest, "commit": "abc123", "repo": "group/repo"},
    )

    store.project_event(event)

    calls = [call[0] for call in driver.calls]
    assert LINK_PACKAGE_ARTIFACT_QUERY in calls
    assert any(call[1].get("purl") == purl for call in driver.calls)
    assert any(call[1].get("artifact_digest") == digest for call in driver.calls)
    assert all(call[2] == "neo4j" for call in driver.calls)
    # Constraints are created once even if the same event is projected again.
    before = len(driver.calls)
    store.project_event(event)
    assert len(driver.calls) > before
    assert store._schema_ready is True


def test_build_projection_links_build_to_commit_and_artifact():
    driver = FakeDriver()
    store = Neo4jGraphStore(driver)
    digest = "sha256:" + "b" * 64
    event = sample_event(
        "build_completed",
        {"type": "build", "id": "build-42"},
        {
            "commit": "deadbeef",
            "run_id": "pipeline-42",
            "gate_result": "pass",
            "image_digest": digest,
            "stage_timings_seconds": {"build": 12},
        },
    )

    store.project_event(event)

    queries = [call[0] for call in driver.calls]
    assert LINK_BUILD_COMMIT_QUERY in queries
    assert LINK_BUILD_ARTIFACT_QUERY in queries
    assert any(call[1].get("build_id") == "build-42" for call in driver.calls)
    assert any(call[1].get("commit_sha") == "deadbeef" for call in driver.calls)


def test_runtime_alert_creates_observed_workload_relationship():
    driver = FakeDriver()
    store = Neo4jGraphStore(driver)
    digest = "sha256:" + "c" * 64
    event = sample_event(
        "runtime_alert",
        {"type": "artifact", "id": digest},
        {"artifact": digest, "workload": "vulnmart-api", "severity": "high"},
    )
    store.project_event(event)
    queries = [call[0] for call in driver.calls]
    assert LINK_OBSERVED_WORKLOAD_QUERY in queries
    assert any(call[1].get("workload") == "vulnmart-api" for call in driver.calls)


def test_policy_decision_is_recorded_separately_from_runtime_observation():
    driver = FakeDriver()
    store = Neo4jGraphStore(driver)
    digest = "sha256:" + "d" * 64
    event = sample_event(
        "policy_decision",
        {"type": "artifact", "id": digest},
        {"image_digest": digest, "workload": "vulnmart-api", "allowed": True, "decision": "allow"},
    )
    store.project_event(event)
    queries = [call[0] for call in driver.calls]
    assert LINK_POLICY_WORKLOAD_QUERY in queries
    assert LINK_OBSERVED_WORKLOAD_QUERY not in queries
    assert any(call[1].get("allowed") is True for call in driver.calls)


def test_blast_radius_returns_build_artifact_and_workload_counts():
    purl = "pkg:pypi/urllib3@2.0.0"
    responses = {
        PACKAGE_QUERY: [{"package_key": "pkg:pypi/urllib3", "ecosystem": "pypi", "package_name": "urllib3", "version": "2.0.0"}],
        ARTIFACTS_QUERY: [{"digest": "sha256:" + "a" * 64}],
        BUILDS_QUERY: [{"build_id": "build-1", "run_id": "run-1", "gate_result": "pass", "completed_at": "2026-12-23T06:00:00Z", "commit_sha": "abc", "artifact_digest": "sha256:" + "a" * 64}],
        OBSERVED_WORKLOADS_QUERY: [{"workload": "vulnmart-api", "artifact_digest": "sha256:" + "a" * 64}],
        POLICY_WORKLOADS_QUERY: [],
    }
    store = Neo4jGraphStore(FakeDriver(responses=responses))

    result = store.blast_radius(purl)

    assert result["status"] == "found"
    assert result["summary"] == {
        "affected_builds": 1,
        "affected_artifacts": 1,
        "observed_workloads": 1,
        "admission_allowed_workloads": 0,
    }
    assert result["builds"][0]["build_id"] == "build-1"


def test_blast_radius_unknown_package_is_empty_not_an_error():
    store = Neo4jGraphStore(FakeDriver())
    result = store.blast_radius("pkg:pypi/not-seen@1.0.0")
    assert result["status"] == "not_found"
    assert result["summary"]["affected_builds"] == 0


def test_package_build_date_query_uses_bound_parameters():
    driver = FakeDriver()
    store = Neo4jGraphStore(driver)
    purl = "pkg:pypi/urllib3@2.0.0"
    store.package_builds_on_date(purl, date(2026, 12, 23))
    query, parameters, database = next(call for call in driver.calls if call[0] == BUILDS_ON_DATE_QUERY)
    assert parameters == {"purl": purl, "used_on": "2026-12-23"}
    assert database == "neo4j"
    assert "date($used_on)" in query


def test_invalid_component_rejected_before_query():
    driver = FakeDriver()
    store = Neo4jGraphStore(driver)
    with pytest.raises(ValueError):
        store.blast_radius("not-a-purl")
    assert driver.calls == []


def test_graph_store_wraps_driver_outages_without_exposing_details():
    store = Neo4jGraphStore(FakeDriver(fail=True))
    with pytest.raises(Neo4jUnavailableError) as error:
        store.blast_radius("pkg:pypi/urllib3@2.0.0")
    assert "simulated Bolt outage" not in str(error.value)


def test_close_releases_driver():
    driver = FakeDriver()
    store = Neo4jGraphStore(driver)
    store.close()
    assert driver.closed is True


def test_r5_sample_graph_fixture_events_match_common_envelope_contract():
    import json
    from pathlib import Path

    from app.schemas.contracts import CommonEventEnvelope

    fixture = (
        Path(__file__).parents[2]
        / "research"
        / "r5-blast-radius"
        / "fixtures"
        / "sample_graph_events.json"
    )
    events = json.loads(fixture.read_text(encoding="utf-8"))
    validated = [CommonEventEnvelope.model_validate(item) for item in events]
    assert [item.event_type for item in validated] == [
        "build_completed", "finding", "runtime_alert"
    ]


def test_all_ten_official_mock_event_types_can_be_projected_without_contract_changes():
    import json
    from pathlib import Path

    from mock_events.generator import VALID_FIXTURES, with_fresh_ids

    examples = Path(__file__).parents[1] / "mock_events" / "examples"
    store = Neo4jGraphStore(FakeDriver())
    for filename in VALID_FIXTURES:
        event = json.loads((examples / filename).read_text(encoding="utf-8"))
        store.project_event(with_fresh_ids(event))
    assert store._schema_ready is True


def test_untrusted_component_is_bound_as_parameter_not_interpolated_into_cypher():
    driver = FakeDriver()
    store = Neo4jGraphStore(driver)
    suspicious = "pkg:pypi/demo@1.0.0') MATCH (n) DETACH DELETE n //"
    store.blast_radius(suspicious)
    package_query, parameters, _database = next(
        call for call in driver.calls if call[0] == PACKAGE_QUERY
    )
    assert suspicious not in package_query
    assert parameters["purl"] == suspicious
