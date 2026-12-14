from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from secops.detections import (
    detect_authentication_bursts, detect_failure_then_success,
    detect_privileged_role_assignment, run_detections,
)
from secops.events import SecurityEvent, load_jsonl


FIXTURE = Path(__file__).parents[1] / "data/events/authentication.jsonl"


def make_event(event_id, minute, outcome, *, principal="user@example.test", event_type="authentication", attributes=None):
    return SecurityEvent(
        event_id=event_id,
        timestamp=datetime(2026, 12, 14, tzinfo=timezone.utc) + timedelta(minutes=minute),
        event_type=event_type, source="test", principal=principal, outcome=outcome,
        resource="test-app", attributes=attributes or {},
    )


def test_authentication_burst_detection_identifies_expected_principal():
    alerts = detect_authentication_bursts(load_jsonl(FIXTURE))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "AUTH-001"
    assert alerts[0].principal == "analyst@example.test"
    assert len(alerts[0].event_ids) == 6


def test_burst_boundary_is_inclusive_and_outside_event_is_excluded():
    events = [make_event(f"f{i}", i, "failure") for i in range(5)]
    assert len(detect_authentication_bursts(events, threshold=5, window_minutes=4)) == 1
    events.append(make_event("f5", 9, "failure"))
    alert = detect_authentication_bursts(events, threshold=5, window_minutes=4)[0]
    assert "f5" not in alert.event_ids


def test_no_burst_when_threshold_is_not_reached():
    events = [make_event(f"f{i}", i * 3, "failure") for i in range(4)]
    assert detect_authentication_bursts(events) == []


def test_success_after_failures_creates_sequence_alert():
    events = [make_event(f"f{i}", i, "failure") for i in range(3)]
    events.append(make_event("success", 4, "success"))
    alerts = detect_failure_then_success(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "AUTH-002"
    assert alerts[0].event_ids == ("f0", "f1", "f2", "success")


def test_success_without_enough_prior_failures_is_not_alerted():
    events = [make_event("f1", 0, "failure"), make_event("ok", 1, "success")]
    assert detect_failure_then_success(events) == []


def test_failures_after_success_do_not_count_as_prior():
    events = [make_event("ok", 0, "success")] + [make_event(f"f{i}", i + 1, "failure") for i in range(4)]
    assert detect_failure_then_success(events) == []


def test_privileged_role_assignment_is_flagged():
    alerts = detect_privileged_role_assignment(load_jsonl(FIXTURE))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "IAM-002"


def test_boolean_string_does_not_escalate_privilege_detection():
    event = make_event("role", 0, "success", event_type="role_assignment", attributes={"privileged": "false"})
    assert detect_privileged_role_assignment([event]) == []


def test_invalid_detection_parameters_are_rejected():
    with pytest.raises(ValueError, match="at least 2"):
        detect_authentication_bursts([], threshold=1)
    with pytest.raises(ValueError, match="positive"):
        detect_failure_then_success([], failure_threshold=0)


def test_combined_detection_output_is_deterministic_for_input_order():
    events = load_jsonl(FIXTURE)
    first = [alert.to_dict() for alert in run_detections(events)]
    second = [alert.to_dict() for alert in run_detections(reversed(events))]
    assert first == second


def test_failure_success_sequence_emits_only_once_after_first_success():
    events = [make_event(f"f{i}", i, "failure") for i in range(3)]
    events.extend([make_event("ok1", 4, "success"), make_event("ok2", 5, "success")])
    alerts = detect_failure_then_success(events)
    assert len(alerts) == 1
    assert alerts[0].event_ids[-1] == "ok1"


def test_failure_success_sequence_expires_outside_window():
    events = [make_event(f"f{i}", i, "failure") for i in range(3)]
    events.append(make_event("late-success", 14, "success"))
    assert detect_failure_then_success(events) == []


def test_failure_success_correlation_separates_different_source_ips():
    events = [
        make_event("f1", 0, "failure", attributes={"source_ip": "192.0.2.10"}),
        make_event("f2", 1, "failure", attributes={"source_ip": "192.0.2.10"}),
        make_event("f3", 2, "failure", attributes={"source_ip": "192.0.2.20"}),
        make_event("ok", 3, "success", attributes={"source_ip": "192.0.2.20"}),
    ]
    assert detect_failure_then_success(events) == []


def test_failure_success_confidence_reflects_available_context():
    events = [
        make_event(f"f{i}", i, "failure", attributes={"device_id": "device-7"})
        for i in range(3)
    ]
    events.append(make_event("ok", 4, "success", attributes={"device_id": "device-7"}))
    alert = detect_failure_then_success(events)[0]
    assert alert.confidence == "high"
    assert "device" in alert.rationale

    no_context = [make_event(f"n{i}", i, "failure") for i in range(3)]
    no_context.append(make_event("nok", 4, "success"))
    alert_without_context = detect_failure_then_success(no_context)[0]
    assert alert_without_context.confidence == "medium"
    assert alert_without_context.severity == "high"
