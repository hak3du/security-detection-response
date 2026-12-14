"""Scenario-based detection evaluation with explicit expected rule labels."""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from .detections import run_detections
from .events import SecurityEvent


KNOWN_RULES = ("AUTH-001", "AUTH-002", "IAM-002")


def _score(tp: int, fp: int, fn: int) -> dict[str, float | int]:
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"true_positives": tp, "false_positives": fp, "false_negatives": fn,
            "precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4)}


def evaluate_scenarios(scenarios: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate emitted rule IDs against scenario-level analyst labels.

    Labels are synthetic ground truth for this fixture set, not real-world
    incident truth. Each scenario contributes one binary decision per rule.
    """
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    details: list[dict[str, Any]] = []
    seen_scenarios: set[str] = set()

    for index, scenario in enumerate(scenarios, 1):
        if not isinstance(scenario, dict):
            raise ValueError(f"scenario {index} must be an object")
        scenario_id = scenario.get("scenario_id")
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            raise ValueError(f"scenario {index} requires a non-empty scenario_id")
        if scenario_id in seen_scenarios:
            raise ValueError(f"duplicate scenario_id: {scenario_id}")
        seen_scenarios.add(scenario_id)

        rows = scenario.get("events")
        expected = scenario.get("expected_rule_ids")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError(f"{scenario_id}: events must be a list of objects")
        if not isinstance(expected, list) or not all(isinstance(rule, str) for rule in expected):
            raise ValueError(f"{scenario_id}: expected_rule_ids must be a list of strings")
        if len(expected) != len(set(expected)):
            raise ValueError(f"{scenario_id}: expected_rule_ids must be unique")
        unknown = set(expected) - set(KNOWN_RULES)
        if unknown:
            raise ValueError(f"{scenario_id}: unknown expected rule IDs: {', '.join(sorted(unknown))}")

        events: list[SecurityEvent] = []
        event_ids: set[str] = set()
        for row in rows:
            event = SecurityEvent.from_mapping(row)
            if event.event_id in event_ids:
                raise ValueError(f"{scenario_id}: duplicate event_id: {event.event_id}")
            event_ids.add(event.event_id)
            events.append(event)

        observed = {alert.rule_id for alert in run_detections(events)}
        expected_set = set(expected)
        for rule in KNOWN_RULES:
            tp = int(rule in expected_set and rule in observed)
            fp = int(rule not in expected_set and rule in observed)
            fn = int(rule in expected_set and rule not in observed)
            totals[rule][0] += tp
            totals[rule][1] += fp
            totals[rule][2] += fn

        details.append({
            "scenario_id": scenario_id,
            "expected_rule_ids": sorted(expected_set),
            "observed_rule_ids": sorted(observed),
            "matched": expected_set == observed,
        })

    per_rule = {
        rule: _score(*totals[rule])
        for rule in KNOWN_RULES
    }
    aggregate = _score(
        sum(value[0] for value in totals.values()),
        sum(value[1] for value in totals.values()),
        sum(value[2] for value in totals.values()),
    )
    aggregate["scenarios"] = len(details)
    aggregate["matched_scenarios"] = sum(item["matched"] for item in details)
    return {"aggregate": aggregate, "per_rule": per_rule, "scenarios": details}
