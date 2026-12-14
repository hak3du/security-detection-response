from pathlib import Path

import pytest

from secops.events import SecurityEvent, events_from_mappings, load_jsonl


def _record():
    return {
        "event_id": "e1", "timestamp": "2026-12-14T08:00:00Z",
        "event_type": "authentication", "source": "test", "principal": "user",
        "outcome": "success", "resource": "app",
        "attributes": {"nested": {"roles": ["reader"]}},
    }


def test_load_jsonl_sorts_events_by_timestamp():
    fixture = Path(__file__).parents[1] / "data/events/authentication.jsonl"
    events = load_jsonl(fixture)
    assert len(events) == 9
    assert events == sorted(events, key=lambda event: (event.timestamp, event.event_id))


def test_event_rejects_timestamp_without_timezone():
    raw = _record()
    raw["timestamp"] = "2026-12-14T08:00:00"
    with pytest.raises(ValueError, match="timezone"):
        SecurityEvent.from_mapping(raw)


def test_event_rejects_non_object_attributes():
    raw = _record()
    raw["attributes"] = []
    with pytest.raises(ValueError, match="JSON object"):
        SecurityEvent.from_mapping(raw)


def test_event_attributes_are_recursively_immutable():
    raw = _record()
    event = SecurityEvent.from_mapping(raw)
    raw["attributes"]["nested"]["roles"].append("admin")
    assert event.attributes["nested"]["roles"] == ("reader",)
    with pytest.raises(TypeError):
        event.attributes["new"] = "value"
    with pytest.raises(TypeError):
        event.attributes["nested"]["new"] = "value"


def test_event_rejects_non_json_attribute_values():
    raw = _record()
    raw["attributes"] = {"bad": object()}
    with pytest.raises(ValueError, match="JSON-compatible"):
        SecurityEvent.from_mapping(raw)


def test_load_jsonl_rejects_duplicate_event_ids(tmp_path):
    import json
    path = tmp_path / "duplicate.jsonl"
    record = json.dumps(_record())
    path.write_text(record + "\n" + record + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate event_id"):
        load_jsonl(path)


def test_from_mapping_rejects_non_string_required_fields():
    raw = _record()
    raw["outcome"] = 7
    with pytest.raises(ValueError, match="outcome must be a string"):
        SecurityEvent.from_mapping(raw)


def test_events_from_mappings_rejects_duplicate_ids():
    record = _record()
    with pytest.raises(ValueError, match="Duplicate event_id"):
        events_from_mappings([record, record])


def test_direct_event_construction_also_freezes_nested_attributes():
    event = SecurityEvent(
        event_id="direct", timestamp=__import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ),
        event_type="authentication", source="test", principal="user",
        outcome="SUCCESS", resource="app", attributes={"nested": {"items": ["one"]}},
    )
    assert event.outcome == "success"
    with pytest.raises(TypeError):
        event.attributes["nested"]["other"] = "value"


def test_direct_event_construction_rejects_naive_timestamp():
    from datetime import datetime
    with pytest.raises(ValueError, match="timezone"):
        SecurityEvent(
            event_id="direct", timestamp=datetime(2026, 12, 14),
            event_type="authentication", source="test", principal="user",
            outcome="success", resource="app", attributes={},
        )
