import sqlite3
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from secops.detections import run_detections
from secops.events import SecurityEvent, load_jsonl
from secops.incident import build_investigation_case
from secops.store import SQLiteStore


def _run():
    from pathlib import Path
    events = load_jsonl(Path(__file__).parents[1] / "data/events/authentication.jsonl")
    alerts = run_detections(events)
    case = build_investigation_case(alerts, events)
    return events, alerts, case


def test_sqlite_store_persists_run_and_is_idempotent(tmp_path):
    events, alerts, case = _run()
    path = tmp_path / "nested" / "secops.db"
    with SQLiteStore(path) as store:
        store.persist_run(events, alerts, case)
        first = store.counts()
        replayed_case = build_investigation_case(alerts, events)
        store.persist_run(events, alerts, replayed_case)
        assert store.counts() == first
        assert first == {
            "events": len(events), "alerts": len(alerts), "cases": 1,
            "evidence": len(case.ledger.entries),
        }


def test_sqlite_store_rejects_identifier_reuse_with_changed_content(tmp_path):
    events, alerts, case = _run()
    with SQLiteStore(tmp_path / "secops.db") as store:
        store.persist_run(events, alerts, case)
        altered = list(events)
        altered[0] = replace(altered[0], resource="different-resource")
        with pytest.raises(ValueError, match="conflicting event_id"):
            store.persist_run(altered, alerts, case)


def test_sqlite_store_rolls_back_new_rows_when_later_record_conflicts(tmp_path):
    events, alerts, case = _run()
    with SQLiteStore(tmp_path / "secops.db") as store:
        store.persist_run(events, alerts, case)
        before = store.counts()
        new_event = SecurityEvent(
            event_id="new-event", timestamp=datetime(2026, 12, 14, tzinfo=timezone.utc),
            event_type="authentication", source="test", principal="new-user",
            outcome="success", resource="portal", attributes={},
        )
        altered_existing = replace(events[0], resource="tampered-resource")
        with pytest.raises(ValueError, match="conflicting event_id"):
            store.persist_run([new_event, altered_existing], alerts, case)
        assert store.counts() == before


def test_store_enables_foreign_keys_and_rejects_future_schema(tmp_path):
    path = tmp_path / "secops.db"
    with SQLiteStore(path) as store:
        assert store.connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 999")
    connection.close()
    with pytest.raises(ValueError, match="newer than supported"):
        SQLiteStore(path)


def test_store_refuses_case_with_tampered_evidence(tmp_path):
    from dataclasses import replace
    events, alerts, case = _run()
    case.ledger.entries[0] = replace(case.ledger.entries[0], note="modified after hashing")
    with SQLiteStore(tmp_path / "secops.db") as store:
        with pytest.raises(ValueError, match="invalid evidence chain"):
            store.persist_run(events, alerts, case)
        assert store.counts() == {"events": 0, "alerts": 0, "cases": 0, "evidence": 0}


def test_persisted_evidence_verification_detects_database_tampering(tmp_path):
    import json
    events, alerts, case = _run()
    with SQLiteStore(tmp_path / "secops.db") as store:
        store.persist_run(events, alerts, case)
        clean = store.verify_integrity()
        assert clean["valid"] is True
        assert clean["cases_checked"] == 1
        assert clean["entries_checked"] == len(case.ledger.entries)

        row = store.connection.execute(
            "SELECT case_id, sequence, payload FROM evidence ORDER BY sequence LIMIT 1"
        ).fetchone()
        payload = json.loads(row["payload"])
        payload["note"] = "modified directly in the database"
        store.connection.execute(
            "UPDATE evidence SET payload = ? WHERE case_id = ? AND sequence = ?",
            (json.dumps(payload), row["case_id"], row["sequence"]),
        )
        assert store.verify_integrity()["valid"] is False
        assert store.verify_integrity()["invalid_cases"] == [case.case_id]


def test_persisted_evidence_verification_detects_deleted_entries(tmp_path):
    events, alerts, case = _run()
    with SQLiteStore(tmp_path / "secops.db") as store:
        store.persist_run(events, alerts, case)
        store.connection.execute(
            "DELETE FROM evidence WHERE case_id = ? AND sequence = 1", (case.case_id,)
        )
        report = store.verify_integrity()
        assert report["valid"] is False
        assert report["invalid_cases"] == [case.case_id]
