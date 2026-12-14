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
    path.write_text('{"event_id": "incomplete"}\\n', encoding="utf-8")
    assert main(["detect", str(path)]) == 2
    assert f"{path}:1" in capsys.readouterr().err


def test_cli_reports_empty_result_without_error(tmp_path, capsys):
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    assert main(["detect", str(path)]) == 0
    assert "No alerts" in capsys.readouterr().out
