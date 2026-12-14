"""Transactional SQLite persistence for local detection runs."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable

from .detections import Alert
from .events import SecurityEvent, thaw_json
from .incident import IncidentCase


_SCHEMA_VERSION = 1


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _event_payload(event: SecurityEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "timestamp": event.timestamp.isoformat(),
        "event_type": event.event_type,
        "source": event.source,
        "principal": event.principal,
        "outcome": event.outcome,
        "resource": event.resource,
        "attributes": thaw_json(event.attributes),
    }


class SQLiteStore:
    """Single-user local store; each persist_run call is an atomic transaction."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, timeout=10.0)
        self.connection.row_factory = sqlite3.Row
        try:
            self.connection.execute("PRAGMA foreign_keys = ON")
            self.connection.execute("PRAGMA busy_timeout = 10000")
            self.connection.execute("PRAGMA synchronous = FULL")
            self._initialize()
        except Exception:
            self.connection.close()
            raise

    def _initialize(self) -> None:
        version = self.connection.execute("PRAGMA user_version").fetchone()[0]
        if version > _SCHEMA_VERSION:
            raise ValueError(
                f"Database schema version {version} is newer than supported {_SCHEMA_VERSION}"
            )
        if version == 0:
            statements = (
                """CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""",
                """CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""",
                """CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""",
                """CREATE TABLE IF NOT EXISTS evidence (
                    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE RESTRICT,
                    sequence INTEGER NOT NULL,
                    entry_hash TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (case_id, sequence),
                    UNIQUE (case_id, entry_hash)
                )""",
                "CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id)",
            )
            with self.connection:
                for statement in statements:
                    self.connection.execute(statement)
                self.connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")

    def persist_run(
        self,
        events: Iterable[SecurityEvent],
        alerts: Iterable[Alert],
        case: IncidentCase | None = None,
    ) -> None:
        """Atomically persist a run; identical IDs/content are idempotent."""
        event_items = list(events)
        alert_items = list(alerts)
        event_payloads = [_event_payload(item) for item in event_items]
        event_rows = [(item["event_id"], _canonical(item)) for item in event_payloads]
        alert_rows = [(item.alert_id, item.rule_id, _canonical(item.to_dict())) for item in alert_items]

        known_event_ids = {item.event_id for item in event_items}
        known_alert_ids = {item.alert_id for item in alert_items}
        for alert in alert_items:
            missing = set(alert.event_ids) - known_event_ids
            if missing:
                raise ValueError(
                    f"alert {alert.alert_id} references events absent from this run: "
                    + ", ".join(sorted(missing))
                )
        if case is not None:
            if not case.ledger.verify():
                raise ValueError("refusing to persist case with invalid evidence chain")
            missing_alerts = set(case.alert_ids) - known_alert_ids
            if missing_alerts:
                raise ValueError(
                    "case references alerts absent from this run: " + ", ".join(sorted(missing_alerts))
                )

        case_payload = _canonical(case.to_dict()) if case is not None else None
        evidence_rows = (
            [(entry.sequence, entry.entry_hash, _canonical({
                "sequence": entry.sequence, "recorded_at": entry.recorded_at,
                "evidence_type": entry.evidence_type, "reference": entry.reference,
                "note": entry.note, "previous_hash": entry.previous_hash,
                "entry_hash": entry.entry_hash,
            })) for entry in case.ledger.entries]
            if case is not None else []
        )

        with self.connection:
            for event_id, payload in event_rows:
                self._insert_immutable("events", "event_id", event_id, payload)
            for alert_id, rule_id, payload in alert_rows:
                existing = self.connection.execute(
                    "SELECT rule_id, payload FROM alerts WHERE alert_id = ?", (alert_id,)
                ).fetchone()
                if existing is None:
                    self.connection.execute(
                        "INSERT INTO alerts(alert_id, rule_id, payload) VALUES (?, ?, ?)",
                        (alert_id, rule_id, payload),
                    )
                elif existing["rule_id"] != rule_id or existing["payload"] != payload:
                    raise ValueError(f"conflicting alert_id already stored: {alert_id}")
            if case is not None:
                existing_case = self.connection.execute(
                    "SELECT payload FROM cases WHERE case_id = ?", (case.case_id,)
                ).fetchone()
                if existing_case is None:
                    self.connection.execute(
                        "INSERT INTO cases(case_id, payload) VALUES (?, ?)",
                        (case.case_id, case_payload),
                    )
                    for sequence, entry_hash, payload in evidence_rows:
                        self.connection.execute(
                            "INSERT INTO evidence(case_id, sequence, entry_hash, payload) VALUES (?, ?, ?, ?)",
                            (case.case_id, sequence, entry_hash, payload),
                        )
                else:
                    # A replay retains the first persisted observation and its evidence timestamps.
                    prior = json.loads(existing_case["payload"])
                    if (
                        prior.get("case_id") != case.case_id
                        or prior.get("alert_ids") != case.alert_ids
                        or prior.get("severity") != case.severity
                    ):
                        raise ValueError(f"conflicting case_id already stored: {case.case_id}")

    def _insert_immutable(self, table: str, key_column: str, key: str, payload: str) -> None:
        existing = self.connection.execute(
            f"SELECT payload FROM {table} WHERE {key_column} = ?", (key,)
        ).fetchone()
        if existing is None:
            self.connection.execute(
                f"INSERT INTO {table}({key_column}, payload) VALUES (?, ?)", (key, payload)
            )
        elif existing["payload"] != payload:
            raise ValueError(f"conflicting {key_column} already stored: {key}")

    def verify_integrity(self) -> dict[str, Any]:
        """Recompute every persisted evidence hash and previous-hash link."""
        case_rows = self.connection.execute(
            "SELECT case_id, payload FROM cases ORDER BY case_id"
        ).fetchall()
        invalid: list[str] = []
        entries_checked = 0
        for case_row in case_rows:
            case_id = case_row["case_id"]
            rows = self.connection.execute(
                "SELECT sequence, entry_hash, payload FROM evidence "
                "WHERE case_id = ? ORDER BY sequence",
                (case_id,),
            ).fetchall()
            previous_hash = "0" * 64
            valid = True
            try:
                case_payload = json.loads(case_row["payload"])
                expected_entries = case_payload["evidence"]
                if not isinstance(expected_entries, list) or len(expected_entries) != len(rows):
                    valid = False
                for expected_sequence, row in enumerate(rows, 1):
                    if not valid:
                        break
                    entry = json.loads(row["payload"])
                    hash_payload = {
                        "sequence": entry["sequence"],
                        "recorded_at": entry["recorded_at"],
                        "evidence_type": entry["evidence_type"],
                        "reference": entry["reference"],
                        "note": entry["note"],
                        "previous_hash": entry["previous_hash"],
                    }
                    digest = hashlib.sha256(_canonical(hash_payload).encode("utf-8")).hexdigest()
                    if (
                        _canonical(entry) != _canonical(expected_entries[expected_sequence - 1])
                        or entry["sequence"] != expected_sequence
                        or row["sequence"] != expected_sequence
                        or entry["previous_hash"] != previous_hash
                        or entry["entry_hash"] != row["entry_hash"]
                        or digest != entry["entry_hash"]
                    ):
                        valid = False
                        break
                    previous_hash = entry["entry_hash"]
                    entries_checked += 1
            except (KeyError, TypeError, ValueError, json.JSONDecodeError):
                valid = False
            if not valid:
                invalid.append(case_id)

        return {
            "valid": not invalid,
            "cases_checked": len(case_rows),
            "entries_checked": entries_checked,
            "invalid_cases": invalid,
        }

    def counts(self) -> dict[str, int]:
        return {
            table: self.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("events", "alerts", "cases", "evidence")
        }

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "SQLiteStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()
