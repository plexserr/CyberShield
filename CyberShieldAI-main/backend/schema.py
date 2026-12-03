"""
schema.py
---------
THE CONTRACT. Every collector and every ingest function in this project
must build its output through make_event() so the Rule Engine, DB, and
AI layers can all rely on one consistent shape.

Do not change this shape without telling the rest of the team — the
rule engine and DB schema are built against exactly these field names.

Event shape:
{
    "event_id":  str (uuid4),
    "timestamp": str (ISO 8601 UTC, e.g. "2026-08-03T10:03:11.123456+00:00"),
    "source":    "process" | "network" | "eventlog" | "filesystem"
                 | "upload_log" | "upload_url" | "upload_email",
    "type":      short event type, e.g. "process_start", "process_end",
                 "connection", "file_created", "file_modified",
                 "log_line", "url_check", "email_header",
    "host":      machine hostname,
    "details":   dict, type-specific fields,
    "raw":       original raw string/line, for traceability (can be None)
}

Usage:
    from schema import make_event

    ev = make_event(
        source="process",
        type_="process_start",
        details={"pid": 1234, "name": "cmd.exe", "parent": "winword.exe"},
        raw=str(proc.info),
    )
"""

import json
import os
import socket
import uuid
from datetime import datetime, timezone

VALID_SOURCES = {
    "process",
    "network",
    "eventlog",
    "filesystem",
    "upload_log",
    "upload_url",
    "upload_email",
}

VALID_TYPES_BY_SOURCE = {
    "process": {"process_start", "process_end"},
    "network": {"connection"},
    "eventlog": {"eventlog_entry"},
    "filesystem": {"file_created", "file_modified", "file_deleted", "file_moved"},
    "upload_log": {"log_line"},
    "upload_url": {"url_check"},
    "upload_email": {"email_header"},
}

_HOSTNAME = socket.gethostname()


def utc_now_iso():
    """Current time as an ISO 8601 UTC string."""
    return datetime.now(timezone.utc).isoformat()


def make_event(source, type_, details=None, raw=None, host=None):
    """
    Build one normalized event dict. This is the ONLY place event dicts
    should be constructed — every collector/ingest function calls this.
    """
    if source not in VALID_SOURCES:
        raise ValueError(
            f"Unknown source '{source}'. Must be one of: {sorted(VALID_SOURCES)}"
        )

    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": utc_now_iso(),
        "source": source,
        "type": type_,
        "host": host or _HOSTNAME,
        "details": details or {},
        "raw": raw,
    }


def validate_event(event):
    """
    Sanity-check an event dict has all required keys and a valid source.
    Returns (True, None) or (False, "reason").
    Useful in tests / before writing to the shared events.jsonl file.
    """
    if not isinstance(event, dict):
        return False, "event must be a dict"

    required_keys = {"event_id", "timestamp", "source", "type", "host", "details", "raw"}
    missing = required_keys - event.keys()
    if missing:
        return False, f"missing keys: {missing}"

    try:
        uuid.UUID(event["event_id"])
    except (AttributeError, TypeError, ValueError):
        return False, "event_id must be a valid UUID"

    if not isinstance(event["timestamp"], str):
        return False, "timestamp must be an ISO 8601 string"
    try:
        datetime.fromisoformat(event["timestamp"])
    except ValueError:
        return False, "timestamp must be a valid ISO 8601 string"

    if event["source"] not in VALID_SOURCES:
        return False, f"invalid source: {event['source']}"
    if not isinstance(event["type"], str) or not event["type"].strip():
        return False, "type must be a non-empty string"
    if event["type"] not in VALID_TYPES_BY_SOURCE[event["source"]]:
        return False, f"invalid type '{event['type']}' for source '{event['source']}'"
    if not isinstance(event["host"], str) or not event["host"].strip():
        return False, "host must be a non-empty string"
    if not isinstance(event["details"], dict):
        return False, "details must be a dict"
    if event["raw"] is not None and not isinstance(event["raw"], str):
        return False, "raw must be a string or None"
    return True, None


def append_event_jsonl(event, filepath="data/events.jsonl"):
    """
    Append a single event as one JSON line to the shared events file.
    This file IS the handoff interface to the DB/backend integration
    person — they can tail/read this without needing your collectors
    running in the same process.
    """
    ok, reason = validate_event(event)
    if not ok:
        raise ValueError(f"Refusing to write invalid event: {reason}")

    parent_dir = os.path.dirname(filepath)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    with open(filepath, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")


if __name__ == "__main__":
    # Quick self-test
    ev = make_event(
        source="process",
        type_="process_start",
        details={"pid": 1234, "name": "cmd.exe"},
        raw="test",
    )
    print(json.dumps(ev, indent=2))
    print("Valid:", validate_event(ev))