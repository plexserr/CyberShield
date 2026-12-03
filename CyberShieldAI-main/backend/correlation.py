"""Correlate related alerts into durable incidents."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from pymongo import DESCENDING

try:
    from .models import _get_db
except ImportError:
    from models import _get_db

DEFAULT_WINDOW_SECONDS = 300


def _parse_time(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def correlation_key(alert: dict) -> str:
    event = alert.get("event", {})
    details = event.get("details", {})
    host = event.get("host") or "unknown-host"
    pid = details.get("pid")
    if pid is not None:
        return f"{host}:pid:{pid}"
    return f"{host}:source:{event.get('source', 'unknown')}"


def correlate_pending(window_seconds: int = DEFAULT_WINDOW_SECONDS, limit: int = 1000) -> int:
    """Attach unassigned alerts to incidents and return the number assigned."""
    if window_seconds <= 0 or limit <= 0:
        raise ValueError("window_seconds and limit must be greater than zero")

    db = _get_db()
    alerts = db["alerts"]
    incidents = db["incidents"]
    pending = alerts.find({"incident_id": {"$exists": False}}).sort("created_at", 1).limit(limit)
    assigned = 0

    for alert in pending:
        event = alert.get("event", {})
        event_time = _parse_time(event.get("timestamp") or alert.get("created_at"))
        key = correlation_key(alert)
        cutoff = (event_time - timedelta(seconds=window_seconds)).isoformat()
        incident = incidents.find_one(
            {"correlation_key": key, "status": "open", "last_seen": {"$gte": cutoff}},
            sort=[("last_seen", DESCENDING)],
        )

        if incident:
            incident_id = incident["incident_id"]
            incidents.update_one(
                {"incident_id": incident_id},
                {
                    "$set": {"last_seen": event_time.isoformat()},
                    "$inc": {"alert_count": 1},
                    "$addToSet": {"alert_ids": str(alert["_id"])},
                },
            )
        else:
            incident_id = str(uuid4())
            incidents.insert_one(
                {
                    "incident_id": incident_id,
                    "correlation_key": key,
                    "host": event.get("host"),
                    "first_seen": event_time.isoformat(),
                    "last_seen": event_time.isoformat(),
                    "alert_count": 1,
                    "alert_ids": [str(alert["_id"])],
                    "status": "open",
                }
            )

        alerts.update_one(
            {"_id": alert["_id"], "incident_id": {"$exists": False}},
            {"$set": {"incident_id": incident_id}},
        )
        assigned += 1

    return assigned
