"""Validate and optionally send the official TrustLine event-envelope fixtures.

Run from control-plane/:
    python -m mock_events.generator --validate-only
    python -m mock_events.generator --send
    python -m mock_events.generator --send --include-invalid

The payloads for non-finding event types are illustrative integration examples,
not new normative contracts. Each producer must confirm its exact payload fields.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any
from uuid import uuid4

from pydantic import ValidationError

from app.schemas.contracts import CommonEventEnvelope

EXAMPLES_DIR = Path(__file__).resolve().parent / "examples"
VALID_FIXTURES = (
    "finding_event.json",
    "package_decision_event.json",
    "build_completed_event.json",
    "sbom_published_event.json",
    "attestation_published_event.json",
    "artifact_signed_event.json",
    "policy_decision_event.json",
    "runtime_alert_event.json",
    "response_action_event.json",
    "attack_run_event.json",
)
INVALID_FIXTURE = "invalid_finding_event.json"


def load_json(path: Path) -> dict[str, Any]:
    """Load one JSON object and reject files whose top-level value is not an object."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read JSON fixture {path.name}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"Fixture {path.name} must contain a JSON object")
    return value


def with_fresh_ids(event: dict[str, Any]) -> dict[str, Any]:
    """Return a copy with new UUIDv4 event/finding IDs for a fresh ingestion run."""
    clone = json.loads(json.dumps(event))
    clone["event_id"] = str(uuid4())
    if clone.get("event_type") == "finding" and isinstance(clone.get("payload"), dict):
        clone["payload"]["id"] = str(uuid4())
    return clone


def validate_fixtures() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Validate all 10 supported event envelopes and confirm the bad fixture is rejected."""
    events: list[dict[str, Any]] = []
    for filename in VALID_FIXTURES:
        data = load_json(EXAMPLES_DIR / filename)
        CommonEventEnvelope.model_validate(data)
        events.append(data)

    invalid = load_json(EXAMPLES_DIR / INVALID_FIXTURE)
    try:
        CommonEventEnvelope.model_validate(invalid)
    except ValidationError:
        return events, invalid
    raise AssertionError("The invalid fixture unexpectedly passed event validation")


def validate_base_url(base_url: str) -> None:
    """Restrict the mock sender to the local TrustLine lab API endpoints."""
    parsed = urlsplit(base_url)
    allowed_hosts = {"localhost", "127.0.0.1", "::1", "control-plane"}
    if (
        parsed.scheme != "http"
        or parsed.hostname not in allowed_hosts
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "TRUSTLINE_API_URL must use http and target localhost, 127.0.0.1, ::1, or control-plane"
        )


def post_event(base_url: str, token: str, event: dict[str, Any], timeout: float) -> tuple[int, str]:
    """POST an event without logging credentials or full event contents."""
    validate_base_url(base_url)
    url = f"{base_url.rstrip('/')}/api/v1/events"
    body = json.dumps(event).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read(512).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(512).decode("utf-8", errors="replace")
    except urllib.error.URLError as exc:
        raise ConnectionError(f"Cannot reach Control Plane at {url}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise ConnectionError(f"Timed out contacting Control Plane at {url}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="TrustLine WS5 synthetic event generator")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--validate-only", action="store_true", help="Validate fixture files without HTTP calls (default)")
    mode.add_argument("--send", action="store_true", help="POST all valid fixtures to /api/v1/events")
    parser.add_argument("--include-invalid", action="store_true", help="Also POST the intentionally invalid finding; expects HTTP 422")
    parser.add_argument("--new-ids", action="store_true", help="Generate fresh UUIDv4 IDs instead of replaying fixed fixture IDs")
    parser.add_argument("--repeat", type=int, default=1, help="Number of fixture passes (default: 1)")
    parser.add_argument("--base-url", default=os.getenv("TRUSTLINE_API_URL", "http://localhost:8000"), help="Control Plane base URL")
    parser.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.repeat < 1 or args.repeat > 100:
        print("ERROR: --repeat must be between 1 and 100", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("ERROR: --timeout must be greater than zero", file=sys.stderr)
        return 2

    try:
        events, invalid = validate_fixtures()
    except (ValueError, AssertionError, ValidationError) as exc:
        print(f"ERROR: fixture validation failed: {exc}", file=sys.stderr)
        return 1

    print(f"Validated {len(events)} valid fixtures covering {len({e['event_type'] for e in events})} event types.")
    print("Confirmed invalid fixture is rejected by the local Pydantic contract model.")

    if not args.send:
        print("Validation-only mode: no HTTP requests were sent.")
        return 0

    try:
        validate_base_url(args.base_url)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    token = os.getenv("TRUSTLINE_API_TOKEN", "").strip()
    if not token:
        print("ERROR: set TRUSTLINE_API_TOKEN in the environment before using --send.", file=sys.stderr)
        return 2

    success = 0
    failures = 0
    for pass_number in range(1, args.repeat + 1):
        for original in events:
            event = with_fresh_ids(original) if args.new_ids else original
            try:
                status_code, _body = post_event(args.base_url, token, event, args.timeout)
            except ConnectionError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1
            expected = 202
            label = "PASS" if status_code == expected else "FAIL"
            print(f"{label} pass={pass_number} event_type={event['event_type']} http={status_code} expected={expected}")
            success += status_code == expected
            failures += status_code != expected

    if args.include_invalid:
        bad_event = with_fresh_ids(invalid) if args.new_ids else invalid
        try:
            status_code, _body = post_event(args.base_url, token, bad_event, args.timeout)
        except ConnectionError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        expected = 422
        label = "PASS" if status_code == expected else "FAIL"
        print(f"{label} event_type=finding_invalid http={status_code} expected={expected}")
        success += status_code == expected
        failures += status_code != expected

    print(f"HTTP checks: {success} passed, {failures} failed.")
    if failures:
        print("The local API must implement POST /api/v1/events before this sender can pass end-to-end.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
