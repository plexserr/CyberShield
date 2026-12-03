"""Read-only comparison of current rule matches with persisted live alerts."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path

try:
    from . import models
    from .rules.engine import RuleEngine
except ImportError:
    import models
    from rules.engine import RuleEngine

DEFAULT_RULES = Path(__file__).resolve().parent / "rules" / "rules.yaml"


def compare_detection(events: list[dict], stored_alerts: list[dict], engine: RuleEngine) -> dict:
    """Compare expected current-rule alerts to stored alerts without writing."""
    events_by_source = Counter(event.get("source", "unknown") for event in events)
    expected = {
        (alert["event"]["event_id"], alert["rule_id"])
        for event in events
        for alert in engine.evaluate(event)
    }
    stored = {
        (alert.get("event", {}).get("event_id"), alert.get("rule_id"))
        for alert in stored_alerts
    }
    missing_by_rule = Counter(rule_id for _, rule_id in expected - stored)

    missing_alert_count = sum(missing_by_rule.values())
    unmatched_stored_count = len(stored - expected)
    if missing_alert_count or unmatched_stored_count:
        status = "attention"
    elif not expected:
        status = "no_rule_matches"
    else:
        status = "pass"

    return {
        "events_scanned": len(events),
        "events_by_source": dict(sorted(events_by_source.items())),
        "rule_matches_expected": len(expected),
        "stored_alerts_scanned": len(stored_alerts),
        "missing_alert_count": missing_alert_count,
        "missing_alerts_by_rule": dict(sorted(missing_by_rule.items())),
        "stored_alerts_without_current_rule_match": unmatched_stored_count,
        "status": status,
    }


def _inserted_at(event: dict) -> datetime:
    object_id = event.get("_id")
    generation_time = getattr(object_id, "generation_time", None)
    if generation_time is None:
        raise ValueError("Live event is missing its MongoDB ObjectId timestamp")
    return generation_time


def run_live_audit(grace_seconds: float = 10, rules_path: str | Path = DEFAULT_RULES) -> dict:
    """Read MongoDB's live events and alerts; never modifies database records."""
    if not math.isfinite(grace_seconds) or grace_seconds < 0:
        raise ValueError("grace_seconds must be finite and non-negative")

    cutoff = datetime.now(timezone.utc) - timedelta(seconds=grace_seconds)
    db = models._get_db()
    all_events = list(db["events"].find({}).sort("_id", 1))
    events = [event for event in all_events if _inserted_at(event) < cutoff]
    alerts = list(db["alerts"].find({}))
    report = compare_detection(events, alerts, RuleEngine(rules_path))
    report.update(
        {
            "database": models.MONGO_DB_NAME,
            "recent_events_skipped": len(all_events) - len(events),
            "grace_seconds": grace_seconds,
        }
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Read-only audit of current rule matches against stored live alerts"
    )
    parser.add_argument(
        "--grace-seconds",
        type=float,
        default=10,
        help="Ignore events inserted this recently to allow the live detector to catch up (default: 10)",
    )
    parser.add_argument("--rules", default=str(DEFAULT_RULES))
    args = parser.parse_args()
    if not math.isfinite(args.grace_seconds) or args.grace_seconds < 0:
        parser.error("--grace-seconds must be finite and non-negative")

    print(json.dumps(run_live_audit(args.grace_seconds, args.rules), indent=2))


if __name__ == "__main__":
    main()
