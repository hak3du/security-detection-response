from pathlib import Path

import pytest

from secops.detections import detect_authentication_bursts, detect_privileged_role_assignment, run_detections
from secops.events import load_jsonl


FIXTURE = Path(__file__).parents[1] / "data/events/authentication.jsonl"


def test_authentication_burst_detection_identifies_expected_principal():
    events = load_jsonl(FIXTURE)
    alerts = detect_authentication_bursts(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "AUTH-001"
    assert alerts[0].principal == "analyst@example.test"
    assert len(alerts[0].event_ids) == 6


def test_privileged_role_assignment_is_flagged():
    alerts = detect_privileged_role_assignment(load_jsonl(FIXTURE))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "IAM-002"
    assert alerts[0].principal == "svc-deploy@example.test"


def test_successful_authentication_alone_does_not_trigger_burst():
    events = [event for event in load_jsonl(FIXTURE) if event.principal == "normal-user@example.test"]
    assert detect_authentication_bursts(events) == []


def test_detection_threshold_must_be_valid():
    with pytest.raises(ValueError, match="at least 2"):
        detect_authentication_bursts([], threshold=1)


def test_combined_detection_output_is_deterministic():
    events = load_jsonl(FIXTURE)
    first = [alert.to_dict() for alert in run_detections(events)]
    second = [alert.to_dict() for alert in run_detections(reversed(events))]
    assert first == second
