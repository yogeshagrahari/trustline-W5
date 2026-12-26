import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.schemas.contracts import CommonEventEnvelope
from mock_events.generator import (
    INVALID_FIXTURE,
    VALID_FIXTURES,
    EXAMPLES_DIR,
    validate_fixtures,
    with_fresh_ids,
)


def test_all_ten_official_event_types_have_valid_envelope_fixtures():
    events, _invalid = validate_fixtures()

    assert len(events) == 10
    assert {event["event_type"] for event in events} == {
        "finding",
        "package_decision",
        "build_completed",
        "sbom_published",
        "attestation_published",
        "artifact_signed",
        "policy_decision",
        "runtime_alert",
        "response_action",
        "attack_run",
    }


def test_invalid_finding_fixture_is_rejected():
    invalid = json.loads((EXAMPLES_DIR / INVALID_FIXTURE).read_text(encoding="utf-8"))

    with pytest.raises(ValidationError):
        CommonEventEnvelope.model_validate(invalid)


def test_generator_loads_exactly_the_declared_fixture_files():
    for filename in VALID_FIXTURES:
        path = EXAMPLES_DIR / filename
        assert path.is_file(), f"Missing event fixture: {filename}"
        assert isinstance(json.loads(path.read_text(encoding="utf-8")), dict)


def test_fresh_ids_are_uuid4_and_do_not_mutate_original_finding():
    finding = json.loads((EXAMPLES_DIR / "finding_event.json").read_text(encoding="utf-8"))
    refreshed = with_fresh_ids(finding)

    assert refreshed["event_id"] != finding["event_id"]
    assert refreshed["payload"]["id"] != finding["payload"]["id"]
    assert finding["event_id"] == "8f14e45f-ea9d-4c93-b2b8-2b3d5f77a001"
    CommonEventEnvelope.model_validate(refreshed)


def test_http_sender_posts_to_contract_endpoint_with_bearer_auth():
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from mock_events.generator import post_event

    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - standard-library handler API
            content_length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
            received.append((self.path, self.headers.get("Authorization"), payload))
            if payload.get("payload", {}).get("severity") == "urgent":
                self.send_response(422)
            else:
                self.send_response(202)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, _format, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        valid = json.loads((EXAMPLES_DIR / "finding_event.json").read_text(encoding="utf-8"))
        invalid = json.loads((EXAMPLES_DIR / INVALID_FIXTURE).read_text(encoding="utf-8"))
        base_url = f"http://127.0.0.1:{server.server_port}"

        valid_status, _ = post_event(base_url, "fake-test-token", valid, 2.0)
        invalid_status, _ = post_event(base_url, "fake-test-token", invalid, 2.0)

        assert valid_status == 202
        assert invalid_status == 422
        assert len(received) == 2
        assert all(item[0] == "/api/v1/events" for item in received)
        assert all(item[1] == "Bearer fake-test-token" for item in received)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_severity_vocabulary_is_enforced_when_present_in_non_finding_payload():
    runtime_alert = json.loads(
        (EXAMPLES_DIR / "runtime_alert_event.json").read_text(encoding="utf-8")
    )
    runtime_alert["payload"]["severity"] = "urgent"

    with pytest.raises(ValidationError):
        CommonEventEnvelope.model_validate(runtime_alert)


def test_sender_refuses_non_lab_destinations():
    from mock_events.generator import validate_base_url

    with pytest.raises(ValueError):
        validate_base_url("https://example.com")
    with pytest.raises(ValueError):
        validate_base_url("http://203.0.113.10:8000")

    validate_base_url("http://localhost:8000")
    validate_base_url("http://control-plane:8000")


def test_explicit_null_severity_is_rejected_when_field_is_present():
    runtime_alert = json.loads(
        (EXAMPLES_DIR / "runtime_alert_event.json").read_text(encoding="utf-8")
    )
    runtime_alert["payload"]["severity"] = None

    with pytest.raises(ValidationError):
        CommonEventEnvelope.model_validate(runtime_alert)

