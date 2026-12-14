import json
from pathlib import Path

from secops.cli import main


FIXTURE = Path(__file__).parents[1] / "data/events/authentication.jsonl"


def test_cli_emits_machine_readable_alerts(capsys):
    assert main(["detect", str(FIXTURE), "--output", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload
    assert {alert["rule_id"] for alert in payload} >= {"AUTH-001", "IAM-002"}


def test_cli_reports_malformed_input_with_nonzero_exit(tmp_path, capsys):
    path = tmp_path / "broken.jsonl"
    path.write_text('{"event_id": "incomplete"}' + chr(10), encoding="utf-8")
    assert main(["detect", str(path)]) == 2
    assert f"{path}:1" in capsys.readouterr().err


def test_cli_reports_empty_result_without_error(tmp_path, capsys):
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    assert main(["detect", str(path)]) == 0
    assert "No alerts" in capsys.readouterr().out


def test_cli_evaluates_labelled_scenarios(capsys):
    scenario_file = Path(__file__).parents[1] / "data/evaluation/scenarios.json"
    assert main(["evaluate", str(scenario_file)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["aggregate"]["matched_scenarios"] == result["aggregate"]["scenarios"]


def test_cli_creates_evidence_linked_investigation_case(capsys):
    assert main(["investigate", str(FIXTURE)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["case_id"].startswith("INC-")
    assert payload["evidence_integrity_verified"] is True
    assert payload["alert_ids"]


def test_cli_persists_investigation_to_sqlite(tmp_path, capsys):
    database = tmp_path / "state" / "secops.db"
    assert main(["investigate", str(FIXTURE), "--database", str(database)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["database"] == str(database)
    import sqlite3
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 9
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] >= 1
        assert connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 1


def test_cli_verifies_persisted_evidence(tmp_path, capsys):
    database = tmp_path / "state" / "secops.db"
    assert main(["investigate", str(FIXTURE), "--database", str(database)]) == 0
    capsys.readouterr()
    assert main(["verify", "--database", str(database)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is True
    assert result["cases_checked"] == 1
