# WS5 mock events

This folder contains harmless synthetic examples and a repeatable event sender
for the TrustLine common envelope in Workflow Guide Sections 5.5 and 5.6.

## Files

- `examples/finding_event.json`: a synthetic Section 5.5 finding inside a Section 5.6 envelope.
- `examples/package_decision_event.json`: illustrative WS2 package decision.
- `examples/build_completed_event.json`: illustrative WS3 build-completed event.
- `examples/sbom_published_event.json`: illustrative WS4 SBOM event.
- `examples/attestation_published_event.json`: illustrative WS4 attestation event.
- `examples/artifact_signed_event.json`: illustrative WS4 signing event.
- `examples/policy_decision_event.json`: illustrative WS4 admission decision.
- `examples/runtime_alert_event.json`: illustrative WS6 runtime alert.
- `examples/response_action_event.json`: illustrative WS6 response action.
- `examples/attack_run_event.json`: illustrative WS6 attack-run event.
- `examples/invalid_finding_event.json`: intentionally invalid finding (`severity: urgent`) for rejection tests.
- `generator.py`: validates fixture files and can POST them to the Control Plane.

**Contract caution:** the workflow guide defines the common envelope and the
common finding schema. It describes the meaning of the other nine event types,
but does not provide their complete mandatory payload schemas. The non-finding
payloads here are therefore illustrative examples based only on the guide's
field descriptions. They are not new shared contracts. The relevant producer
(WS2, WS3, WS4 or WS6) must confirm its payload fields before strict validation
or cross-workstream integration is finalized.

## 1. Validate fixtures locally (no server required)

Run from `control-plane/` with the project virtual environment activated:

```bash
python -m mock_events.generator --validate-only
```

Expected output:

```text
Validated 10 valid fixtures covering 10 event types.
Confirmed invalid fixture is rejected by the local Pydantic contract model.
Validation-only mode: no HTTP requests were sent.
```

## 2. Send fixtures to the local Control Plane

The sender uses `TRUSTLINE_API_URL` (default `http://localhost:8000`) and reads
the token from `TRUSTLINE_API_TOKEN`. It never accepts or prints a token on the
command line.

```bash
export TRUSTLINE_API_URL="http://localhost:8000"
export TRUSTLINE_API_TOKEN="replace-with-a-fake-local-lab-token"
python -m mock_events.generator --send
```

The sender expects HTTP 202 for each valid event. The endpoint is defined in
`openapi.yaml`, but the current Phase 2 backend skeleton does not yet implement
`POST /api/v1/events`; sending will return HTTP 404 until Phase 4 adds the route.

## 3. Demonstrate invalid-event rejection

After Phase 4 implements event ingestion and validation:

```bash
python -m mock_events.generator --send --include-invalid
```

Expected behavior: all ten valid fixture posts receive HTTP 202, while the
intentionally invalid finding receives HTTP 422.

## 4. Repeatable runs

By default the sender replays the same fixed sample UUIDs. This makes tests
repeatable. To generate new UUIDv4 values for each send, use:

```bash
python -m mock_events.generator --send --new-ids --repeat 2
```

`--repeat` accepts values from 1 to 100. Avoid replaying a fixture with the
same event ID after persistence is implemented unless you are intentionally
testing duplicate-event handling.

## Safety

All fixture data is fictional. No real secrets, credentials, customer data,
public infrastructure or external systems are contacted. The sender only posts
to the explicitly configured Control Plane base URL.
