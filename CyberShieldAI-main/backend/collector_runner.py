"""
collector_runner.py
---------------------
Runs continuously and populates MongoDB with real, normalized system events from every
source (process, network, event log, filesystem).

Usage:
    python collector_runner.py

Stop with Ctrl+C — all collector threads shut down cleanly.

Configuration:
    Edit POLL_INTERVAL_SECONDS and WATCH_DIRECTORY below as needed.
"""

import time
import threading
import os
import logging

try:
    from .models import init_db, insert_event
    from .collectors import process_monitor, network_monitor, eventlog_monitor, file_monitor
except ImportError:
    from models import init_db, insert_event
    from collectors import process_monitor, network_monitor, eventlog_monitor, file_monitor

POLL_INTERVAL_SECONDS = 3
# Pick a directory that's likely to see activity for demo purposes.
# Downloads is a good default — phishing/malware demos usually land there.
WATCH_DIRECTORY = os.path.join(os.path.expanduser("~"), "Downloads")

_stop_event = threading.Event()
logger = logging.getLogger(__name__)


def _store_events(events):
    """Persist a batch without allowing one transient failure to kill a loop."""
    for event in events:
        try:
            insert_event(event)
        except Exception:
            logger.exception(
                "Failed to persist %s event (event_id=%s)",
                event.get("source"),
                event.get("event_id"),
            )


def process_loop():
    previous_snapshot = {}
    while not _stop_event.is_set():
        try:
            events, previous_snapshot = process_monitor.poll(previous_snapshot)
            _store_events(events)
            for e in events:
                print(f"[process] {e['type']}: {e['details'].get('name')} (pid {e['details'].get('pid')})")
        except Exception:
            logger.exception("Process collector iteration failed")
        _stop_event.wait(POLL_INTERVAL_SECONDS)


def network_loop():
    previous_snapshot = {}
    while not _stop_event.is_set():
        try:
            events, previous_snapshot = network_monitor.poll(previous_snapshot)
            _store_events(events)
            for e in events:
                print(f"[network] {e['type']}: {e['details'].get('local_addr')} -> {e['details'].get('remote_addr')}")
        except Exception:
            logger.exception("Network collector iteration failed")
        _stop_event.wait(POLL_INTERVAL_SECONDS)


def eventlog_loop():
    # Event logs change less frequently — poll on a longer interval to
    # avoid hammering the Windows API for no reason.
    interval = max(POLL_INTERVAL_SECONDS * 3, 10)
    while not _stop_event.is_set():
        try:
            events = eventlog_monitor.poll()
            _store_events(events)
            for e in events:
                print(f"[eventlog] {e['type']}: event_id={e['details'].get('event_id')} source={e['details'].get('source_name')}")
        except Exception:
            logger.exception("Event-log collector iteration failed")
        _stop_event.wait(interval)


def main():
    print("=" * 60)
    print("CyberShieldAI — Phase 1 Collector Runner")
    print("=" * 60)

    init_db()

    threads = [
        threading.Thread(target=process_loop, daemon=True, name="process_loop"),
        threading.Thread(target=network_loop, daemon=True, name="network_loop"),
        threading.Thread(target=eventlog_loop, daemon=True, name="eventlog_loop"),
    ]
    for t in threads:
        t.start()

    # File watcher manages its own thread internally via watchdog's Observer
    observer = None
    if os.path.isdir(WATCH_DIRECTORY):
        observer = file_monitor.start_watching(WATCH_DIRECTORY)
    else:
        print(f"[collector_runner] Watch directory not found, skipping: {WATCH_DIRECTORY}")

    print(f"\nCollecting events every {POLL_INTERVAL_SECONDS}s. Press Ctrl+C to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[collector_runner] Stopping...")
        _stop_event.set()
        if observer:
            observer.stop()
            observer.join()
        for t in threads:
            t.join(timeout=2)
        print("[collector_runner] Stopped cleanly.")


if __name__ == "__main__":
    main()
