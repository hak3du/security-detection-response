import sqlite3

import pytest

from secops.detections import run_detections
from secops.events import load_jsonl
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
        store.persist_run(events, alerts, case)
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
        from dataclasses import replace
        altered[0] = replace(altered[0], resource="different-resource")
        with pytest.raises(ValueError, match="conflicting event_id"):
            store.persist_run(altered, alerts, case)


def test_sqlite_store_rolls_back_entire_batch_on_conflict(tmp_path):
    events, alerts, case = _run()
    with SQLiteStore(tmp_path / "secops.db") as store:
        store.persist_run(events, alerts, case)
        before = store.counts()
        with pytest.raises(ValueError, match="conflicting event_id"):
            store.persist_run(events + [events[0]], alerts, case)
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
