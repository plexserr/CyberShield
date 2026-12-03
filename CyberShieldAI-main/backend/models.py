"""
models.py
---------
MongoDB storage layer for CyberShieldAI events.

Every collector (process, network, eventlog, filesystem, upload) writes into
the SAME `events` collection using the same normalized schema:

    {
        "event_id": "uuid4 string",
        "timestamp": "2026-07-22T10:03:11Z",
        "source": "process|network|eventlog|filesystem|upload_*",
        "type": "process_start",
        "host": "machine hostname",
        "details": { ... },
        "raw": "..."
    }

Unlike SQLite, `details` is stored as a native nested document — no JSON
serialization needed, and different sources can have wildly different
detail shapes without any schema migration.

Connection config is read from environment variables so you can point this
at local MongoDB or Atlas without changing code:
    MONGO_URI  (default: mongodb://localhost:27017)
    MONGO_DB   (default: cybershield)
"""

import os
from datetime import datetime, timezone
from pymongo import ASCENDING, MongoClient, DESCENDING
from pymongo.errors import ConnectionFailure

try:
    from .schema import make_event, validate_event
except ImportError:
    from schema import make_event, validate_event

MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB_NAME = os.environ.get("MONGO_DB", "cybershield")

_client = None
_db = None


def _get_db():
    """Lazily create a single shared MongoClient/connection for the process."""
    global _client, _db
    if _db is None:
        _client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
        _db = _client[MONGO_DB_NAME]
    return _db


def init_db():
    """
    Verify the connection works and ensure indexes exist.
    MongoDB creates the database/collection automatically on first insert,
    so there's no "CREATE TABLE" step — we just set up indexes for the
    queries we know we'll run a lot (recent events, filter by source).
    """
    db = _get_db()
    try:
        _client.admin.command("ping")
    except ConnectionFailure:
        raise RuntimeError("Could not connect to MongoDB. Is MongoDB running?") from None

    events = db["events"]
    events.create_index([("timestamp", DESCENDING)])
    events.create_index([("source", 1)])
    alerts = db["alerts"]
    alerts.create_index([("created_at", DESCENDING)])
    alerts.create_index([("severity", 1)])
    alerts.create_index([("event.event_id", 1)])
    alerts.create_index([("incident_id", 1)])
    alerts.create_index(
        [("event.event_id", ASCENDING), ("rule_id", ASCENDING)],
        unique=True,
        name="event_rule_unique",
    )
    incidents = db["incidents"]
    incidents.create_index([("last_seen", DESCENDING)])
    incidents.create_index([("correlation_key", 1), ("status", 1), ("last_seen", DESCENDING)])
    print(f"[models] Connected to MongoDB, db='{MONGO_DB_NAME}'")


def insert_event(event: dict):
    """Insert one normalized event dict into the events collection."""
    valid, reason = validate_event(event)
    if not valid:
        raise ValueError(f"Refusing to insert invalid event: {reason}")
    db = _get_db()
    doc = dict(event)  # shallow copy so we don't mutate the caller's dict
    db["events"].insert_one(doc)


def insert_alert(alert: dict) -> bool:
    """Insert one alert once, returning False when it already exists.

    The unique event/rule index makes replaying an unacknowledged event safe:
    a retry cannot create a duplicate alert.
    """
    event = alert.get("event")
    event_id = event.get("event_id") if isinstance(event, dict) else None
    rule_id = alert.get("rule_id")
    if not event_id or not rule_id:
        raise ValueError("Alert requires event.event_id and rule_id")

    document = dict(alert)
    document["created_at"] = datetime.now(timezone.utc).isoformat()
    result = _get_db()["alerts"].update_one(
        {"event.event_id": event_id, "rule_id": rule_id},
        {"$setOnInsert": document},
        upsert=True,
    )
    return result.upserted_id is not None


def get_alerts(
    limit: int = 100,
    severity: str | None = None,
    rule_id: str | None = None,
    source: str | None = None,
    incident_id: str | None = None,
):
    """Fetch recent alerts with optional indexed/filterable fields."""
    query = {}
    if severity:
        query["severity"] = severity
    if rule_id:
        query["rule_id"] = rule_id
    if source:
        query["event.source"] = source
    if incident_id:
        query["incident_id"] = incident_id

    cursor = _get_db()["alerts"].find(query).sort("created_at", DESCENDING).limit(limit)
    alerts = []
    for document in cursor:
        document["id"] = str(document.pop("_id"))
        alerts.append(document)
    return alerts


def get_incidents(limit: int = 100, status: str | None = None):
    """Fetch recent correlated incidents for dashboard timelines."""
    query = {"status": status} if status else {}
    cursor = _get_db()["incidents"].find(query).sort("last_seen", DESCENDING).limit(limit)
    incidents = []
    for document in cursor:
        document["id"] = str(document.pop("_id"))
        incidents.append(document)
    return incidents


def get_events(limit: int = 100, source: str | None = None):
    """
    Fetch the most recent events, newest first.
    Optionally filter by source (e.g. "process", "network", "eventlog", "filesystem").
    """
    db = _get_db()
    query = {"source": source} if source else {}

    cursor = db["events"].find(query).sort("_id", DESCENDING).limit(limit)

    events = []
    for doc in cursor:
        doc["id"] = str(doc.pop("_id"))  # ObjectId isn't JSON-serializable by default
        events.append(doc)
    return events

if __name__ == "__main__":
    # Quick manual test: run `python models.py` to confirm the connection works
    init_db()
    insert_event(make_event("process", "process_start", {"pid": 1234, "name": "test.exe"}))
    print(get_events(limit=5))
