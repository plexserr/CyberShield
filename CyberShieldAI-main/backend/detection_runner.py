"""Continuously evaluate MongoDB events and persist rule alerts.

The runner acknowledges the event watermark only after every event in a
batch has been evaluated and its alerts have been persisted. Alert writes are
idempotent, so a crash before acknowledgement safely replays the batch.
"""

from __future__ import annotations

import argparse
import logging
import time
from pathlib import Path

try:
    from .models import init_db, insert_alert
    from .correlation import correlate_pending
    from .rules.engine import RuleEngine
    from .rules.mongo_reader import MongoEventStream
except ImportError:
    from models import init_db, insert_alert
    from correlation import correlate_pending
    from rules.engine import RuleEngine
    from rules.mongo_reader import MongoEventStream

logger = logging.getLogger(__name__)
DEFAULT_RULES = Path(__file__).resolve().parent / "rules" / "rules.yaml"


def process_once(stream: MongoEventStream, engine: RuleEngine) -> tuple[int, int]:
    """Process one event batch and return ``(events, new_alerts)``."""
    events, watermark = stream.read_new()
    new_alerts = 0
    for event in events:
        for alert in engine.evaluate(event):
            if insert_alert(alert):
                new_alerts += 1
    stream.acknowledge(watermark)
    return len(events), new_alerts


def run(interval: float = 2.0, rules_path: str | Path = DEFAULT_RULES, watermark_path: str = "data/rule_engine.watermark"):
    """Run the detection loop until interrupted."""
    if interval <= 0:
        raise ValueError("interval must be greater than zero")
    init_db()
    stream = MongoEventStream(watermark_path)
    engine = RuleEngine(rules_path)
    logger.info("Detection runner started")
    try:
        while True:
            processed, created = process_once(stream, engine)
            correlate_pending()
            if processed or created:
                logger.info("Processed %d events and created %d new alerts", processed, created)
            time.sleep(interval)
    except KeyboardInterrupt:
        logger.info("Detection runner stopped")


def main():
    parser = argparse.ArgumentParser(description="Run the CyberShieldAI detection engine")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--rules", default=str(DEFAULT_RULES))
    parser.add_argument("--watermark", default="data/rule_engine.watermark")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    run(args.interval, args.rules, args.watermark)


if __name__ == "__main__":
    main()
