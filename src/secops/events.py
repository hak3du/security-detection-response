"""Bounded loading and validation for normalized security events."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterable, Mapping

# Resource limits are part of the ingestion contract, not deployment suggestions.
MAX_JSONL_LINE_BYTES = 256 * 1024
MAX_ATTRIBUTE_BYTES = 64 * 1024
MAX_ATTRIBUTE_DEPTH = 8
MAX_ATTRIBUTE_NODES = 2_048
MAX_FIELD_LENGTH = 512
_CONTROL_CHARS = set(range(0, 32)) | {127}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"Non-finite JSON number is not permitted: {value}")


def _validate_text(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Event field {field_name} must be a non-empty string")
    value = value.strip()
    if len(value) > MAX_FIELD_LENGTH:
        raise ValueError(f"Event field {field_name} exceeds {MAX_FIELD_LENGTH} characters")
    if any(ord(char) in _CONTROL_CHARS for char in value):
        raise ValueError(f"Event field {field_name} contains control characters")
    return value


def _validate_attributes(value: Mapping[str, Any]) -> None:
    """Bound nested JSON before freezing or persisting untrusted attributes."""
    try:
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("Event attributes must contain JSON-compatible values") from exc
    if len(encoded) > MAX_ATTRIBUTE_BYTES:
        raise ValueError(f"Event attributes exceed {MAX_ATTRIBUTE_BYTES} bytes")

    stack: list[tuple[Any, int]] = [(value, 1)]
    nodes = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > MAX_ATTRIBUTE_NODES:
            raise ValueError(f"Event attributes exceed {MAX_ATTRIBUTE_NODES} nodes")
        if depth > MAX_ATTRIBUTE_DEPTH:
            raise ValueError(f"Event attributes exceed nesting depth {MAX_ATTRIBUTE_DEPTH}")
        if isinstance(item, Mapping):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise ValueError("Event attribute keys must be strings")
                if any(ord(char) in _CONTROL_CHARS for char in key):
                    raise ValueError("Event attribute keys must not contain control characters")
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            stack.extend((child, depth + 1) for child in item)
        elif isinstance(item, str) and any(ord(char) in _CONTROL_CHARS for char in item):
            raise ValueError("Event attribute strings must not contain control characters")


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
            object.__setattr__(
                self, field_name, _validate_text(getattr(self, field_name), field_name)
            )
        if not isinstance(self.timestamp, datetime):
            raise ValueError("Event timestamp must be a datetime")
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("Event timestamp must include a timezone")
        object.__setattr__(self, "timestamp", self.timestamp.astimezone(timezone.utc))
        object.__setattr__(self, "outcome", self.outcome.lower())
        if not isinstance(self.attributes, Mapping):
            raise ValueError("Event attributes must be a JSON object")
        attributes = thaw_json(self.attributes)
        _validate_attributes(attributes)
        object.__setattr__(self, "attributes", _freeze(attributes))

    @classmethod
    def from_mapping(cls, raw: dict[str, Any]) -> "SecurityEvent":
        if not isinstance(raw, dict):
            raise ValueError("Event record must be an object")
        required = (
            "event_id", "timestamp", "event_type", "source",
            "principal", "outcome", "resource",
        )
        missing = [key for key in required if key not in raw or raw[key] is None or raw[key] == ""]
        if missing:
            raise ValueError(f"Missing required event fields: {', '.join(missing)}")
        for key in required:
            if not isinstance(raw[key], str):
                raise ValueError(f"Event field {key} must be a string")
            _validate_text(raw[key], key)

        timestamp_text = raw["timestamp"]
        try:
            timestamp = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("Invalid ISO-8601 event timestamp") from exc
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("Event timestamp must include a timezone")
        attributes = raw.get("attributes", {})
        if not isinstance(attributes, dict):
            raise ValueError("Event attributes must be a JSON object")
        _validate_attributes(attributes)
        return cls(
            event_id=raw["event_id"], timestamp=timestamp, event_type=raw["event_type"],
            source=raw["source"], principal=raw["principal"], outcome=raw["outcome"],
            resource=raw["resource"], attributes=attributes,
        )


def load_jsonl(path: str | Path) -> list[SecurityEvent]:
    """Load bounded JSON Lines events without reading an unbounded line into memory."""
    events: list[SecurityEvent] = []
    seen_event_ids: set[str] = set()
    with Path(path).open("rb") as stream:
        line_number = 0
        while True:
            raw_line = stream.readline(MAX_JSONL_LINE_BYTES + 1)
            if not raw_line:
                break
            line_number += 1
            if len(raw_line) > MAX_JSONL_LINE_BYTES:
                raise ValueError(
                    f"{path}:{line_number}: JSONL record exceeds {MAX_JSONL_LINE_BYTES} bytes"
                )
            try:
                line = raw_line.decode("utf-8")
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                raw = json.loads(
                    line, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant
                )
                if not isinstance(raw, dict):
                    raise ValueError("Each JSONL record must be an object")
                event = SecurityEvent.from_mapping(raw)
                if event.event_id in seen_event_ids:
                    raise ValueError(f"Duplicate event_id: {event.event_id}")
                seen_event_ids.add(event.event_id)
                events.append(event)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
    return sorted(events, key=lambda event: (event.timestamp, event.event_id))

def events_from_mappings(rows: Iterable[dict[str, Any]]) -> list[SecurityEvent]:
    events = [SecurityEvent.from_mapping(row) for row in rows]
    identifiers = [event.event_id for event in events]
    if len(identifiers) != len(set(identifiers)):
        raise ValueError("Duplicate event_id in event mappings")
    return sorted(events, key=lambda event: (event.timestamp, event.event_id))
