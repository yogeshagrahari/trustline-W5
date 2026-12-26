import json
from pathlib import Path

from app.schemas.contracts import CommonEventEnvelope


def test_sample_finding_event_matches_common_contract():
    sample_path = (
        Path(__file__).parents[1]
        / "mock_events"
        / "examples"
        / "finding_event.json"
    )
    payload = json.loads(sample_path.read_text(encoding="utf-8"))

    event = CommonEventEnvelope.model_validate(payload)

    assert event.event_type == "finding"
    assert event.payload["severity"] == "high"
