from pathlib import Path

import pytest

from secops.events import SecurityEvent, events_from_mappings, load_jsonl


def test_load_jsonl_sorts_events_by_timestamp():
    fixture = Path(__file__).parents[1] / "data/events/authentication.jsonl"
    events = load_jsonl(fixture)
    assert len(events) == 9
    assert events == sorted(events, key=lambda event: (event.timestamp, event.event_id))


def test_event_rejects_timestamp_without_timezone():
    raw = {
        "event_id": "e1", "timestamp": "2026-12-14T08:00:00",
        "event_type": "authentication", "source": "test", "principal": "user",
        "outcome": "success", "resource": "app", "attributes": {},
    }
    with pytest.raises(ValueError, match="timezone"):
        SecurityEvent.from_mapping(raw)


def test_event_rejects_non_object_attributes():
    raw = {
        "event_id": "e1", "timestamp": "2026-12-14T08:00:00Z",
        "event_type": "authentication", "source": "test", "principal": "user",
        "outcome": "success", "resource": "app", "attributes": [],
    }
    with pytest.raises(ValueError, match="JSON object"):
        SecurityEvent.from_mapping(raw)


def test_load_jsonl_rejects_duplicate_event_ids(tmp_path):
    path = tmp_path / "duplicate.jsonl"
    record = (
        '{"event_id":"same","timestamp":"2026-12-14T08:00:00Z",'
        '"event_type":"authentication","source":"test","principal":"user",'
        '"outcome":"success","resource":"app","attributes":{}}'
    )
    path.write_text(record + "\n" + record + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate event_id"):
        load_jsonl(path)


def test_from_mapping_rejects_non_string_required_fields():
    record = {
        "event_id": "evt", "timestamp": "2026-12-14T08:00:00Z",
        "event_type": "authentication", "source": "test", "principal": "user",
        "outcome": 7, "resource": "app", "attributes": {},
    }
    with pytest.raises(ValueError, match="outcome must be a string"):
        SecurityEvent.from_mapping(record)


def test_events_from_mappings_rejects_duplicate_ids():
    record = {
        "event_id": "same", "timestamp": "2026-12-14T08:00:00Z",
        "event_type": "authentication", "source": "test", "principal": "user",
        "outcome": "success", "resource": "app", "attributes": {},
    }
    with pytest.raises(ValueError, match="Duplicate event_id"):
        events_from_mappings([record, record])
