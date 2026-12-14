"""Loading and validation for normalized security events."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterable, Mapping


def _freeze(value: Any) -> Any:
    """Recursively freeze parsed JSON so frozen events are actually immutable."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def thaw_json(value: Any) -> Any:
    """Return ordinary JSON-compatible containers from frozen event attributes."""
    if isinstance(value, Mapping):
        return {key: thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw_json(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    event_id: str
    timestamp: datetime
    event_type: str
    source: str
    principal: str
    outcome: str
    resource: str
    attributes: Mapping[str, Any]

    def __post_init__(self) -> None:
        """Enforce the event contract even when callers bypass from_mapping."""
        for field_name in (
            "event_id", "event_type", "source", "principal", "outcome", "resource"
        ):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Event field {field_name} must be a non-empty string")
            object.__setattr__(self, field_name, value.strip())

        if not isinstance(self.timestamp, datetime):
            raise ValueError("Event timestamp must be a datetime")
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("Event timestamp must include a timezone")
        object.__setattr__(self, "timestamp", self.timestamp.astimezone(timezone.utc))
        object.__setattr__(self, "outcome", self.outcome.lower())

        if not isinstance(self.attributes, Mapping):
            raise ValueError("Event attributes must be a JSON object")
        attributes = thaw_json(self.attributes)
        try:
            json.dumps(attributes)
        except (TypeError, ValueError) as exc:
            raise ValueError("Event attributes must contain JSON-compatible values") from exc
        object.__setattr__(self, "attributes", _freeze(attributes))

    @classmethod
    def from_mapping(cls, raw: dict[str, Any]) -> "SecurityEvent":
        if not isinstance(raw, dict):
            raise ValueError("Event record must be an object")
        required = ("event_id", "timestamp", "event_type", "source", "principal", "outcome", "resource")
        missing = [key for key in required if key not in raw or raw[key] is None or raw[key] == ""]
        if missing:
            raise ValueError(f"Missing required event fields: {', '.join(missing)}")
        for key in required:
            if not isinstance(raw[key], str):
                raise ValueError(f"Event field {key} must be a string")
            if not raw[key].strip():
                raise ValueError(f"Event field {key} must not be blank")

        timestamp_text = raw["timestamp"]
        try:
            timestamp = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"Invalid ISO-8601 timestamp: {timestamp_text}") from exc
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("Event timestamp must include a timezone")

        attributes = raw.get("attributes", {})
        if not isinstance(attributes, dict):
            raise ValueError("Event attributes must be a JSON object")
        try:
            json.dumps(attributes)
        except (TypeError, ValueError) as exc:
            raise ValueError("Event attributes must contain JSON-compatible values") from exc

        return cls(
            event_id=raw["event_id"].strip(),
            timestamp=timestamp.astimezone(timezone.utc),
            event_type=raw["event_type"].strip(),
            source=raw["source"].strip(),
            principal=raw["principal"].strip(),
            outcome=raw["outcome"].strip().lower(),
            resource=raw["resource"].strip(),
            attributes=_freeze(attributes),
        )


def load_jsonl(path: str | Path) -> list[SecurityEvent]:
    """Load JSON Lines events, rejecting malformed records with line context."""
    events: list[SecurityEvent] = []
    seen_event_ids: set[str] = set()
    for line_number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            raw = json.loads(line)
            if not isinstance(raw, dict):
                raise ValueError("Each JSONL record must be an object")
            event = SecurityEvent.from_mapping(raw)
            if event.event_id in seen_event_ids:
                raise ValueError(f"Duplicate event_id: {event.event_id}")
            seen_event_ids.add(event.event_id)
            events.append(event)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{path}:{line_number}: {exc}") from exc
    return sorted(events, key=lambda event: (event.timestamp, event.event_id))


def events_from_mappings(rows: Iterable[dict[str, Any]]) -> list[SecurityEvent]:
    events = [SecurityEvent.from_mapping(row) for row in rows]
    identifiers = [event.event_id for event in events]
    if len(identifiers) != len(set(identifiers)):
        raise ValueError("Duplicate event_id in event mappings")
    return sorted(events, key=lambda event: (event.timestamp, event.event_id))
