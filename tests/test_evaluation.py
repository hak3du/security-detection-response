import json
from pathlib import Path

import pytest

from secops.evaluation import evaluate_scenarios


FIXTURE = Path(__file__).parents[1] / "data/evaluation/scenarios.json"


def test_reference_scenarios_have_perfect_fixture_metrics():
    result = evaluate_scenarios(json.loads(FIXTURE.read_text(encoding="utf-8")))
    assert result["aggregate"]["scenarios"] == 9
    assert result["aggregate"]["matched_scenarios"] == 3
    assert result["aggregate"]["precision"] == 1.0
    assert result["aggregate"]["recall"] == 1.0
    assert result["aggregate"]["f1"] == 1.0


def test_evaluator_rejects_duplicate_scenario_ids():
    scenario = {"scenario_id": "same", "events": [], "expected_rule_ids": []}
    with pytest.raises(ValueError, match="duplicate scenario_id"):
        evaluate_scenarios([scenario, scenario])


def test_evaluator_rejects_unknown_expected_rules():
    scenario = {"scenario_id": "bad", "events": [], "expected_rule_ids": ["NOT-A-RULE"]}
    with pytest.raises(ValueError, match="unknown expected rule"):
        evaluate_scenarios([scenario])


def test_evaluator_counts_false_positive_and_false_negative():
    # An empty expected label with an AUTH-001 trigger is a false positive.
    base = {
        "event_type": "authentication", "source": "synthetic", "principal": "user@example.test",
        "outcome": "failure", "resource": "portal", "attributes": {},
    }
    events = [
        {**base, "event_id": f"f{i}", "timestamp": f"2026-12-14T10:0{i}:00Z"}
        for i in range(5)
    ]
    result = evaluate_scenarios([{"scenario_id": "unlabelled-burst", "events": events, "expected_rule_ids": []}])
    assert result["per_rule"]["AUTH-001"]["false_positives"] == 1
    assert result["per_rule"]["AUTH-001"]["precision"] == 0.0

    missed = evaluate_scenarios([{
        "scenario_id": "missed-burst", "events": events, "expected_rule_ids": ["AUTH-001"]
    }])
    assert missed["per_rule"]["AUTH-001"]["false_negatives"] == 1
    assert missed["per_rule"]["AUTH-001"]["recall"] == 0.0
