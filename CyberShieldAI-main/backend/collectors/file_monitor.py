"""
collectors/file_monitor.py
----------------------------
Watches a directory (e.g. Downloads, Temp) for file creation, modification,
and deletion using the `watchdog` library, and normalizes each change into
the standard event schema.

Unlike the other collectors, this one is event-driven (not polling) —
`watchdog` runs its own background thread and calls our handler whenever
something happens.
"""

import os
import sys
import logging
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Support both `python -m collectors.file_monitor` and direct execution with
# `python backend/collectors/file_monitor.py` from the project root.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from ..models import insert_event
    from ..schema import make_event
except ImportError:
    from models import insert_event
    from schema import make_event

logger = logging.getLogger(__name__)

DEFAULT_WATCH_DIR = os.path.join(os.path.expanduser("~"), "Downloads")


class NormalizingEventHandler(FileSystemEventHandler):
    """
    Converts watchdog's raw filesystem events into our normalized schema
    and writes them straight to the DB (since this runs on its own thread,
    it's simplest for it to store events immediately rather than queueing).
    """

    def on_created(self, event):
        self._handle("file_created", event)

    def on_modified(self, event):
        self._handle("file_modified", event)

    def on_deleted(self, event):
        self._handle("file_deleted", event)

    def on_moved(self, event):
        self._handle(
            "file_moved",
            event,
            extra={"dest_path": getattr(event, "dest_path", None)},
        )

    def _handle(self, event_type, event, extra=None):
        if event.is_directory:
            return  # skip directory-level events, only care about files

        details = {"path": event.src_path, "is_directory": event.is_directory}
        if extra:
            details.update(extra)

        try:
            insert_event(make_event(source="filesystem", type_=event_type, details=details))
        except Exception:
            logger.exception("Failed to persist filesystem event for %s", event.src_path)
            return
        print(f"[file_monitor] {event_type}: {event.src_path}")


def start_watching(path: str = DEFAULT_WATCH_DIR):
    """
    Start watching `path` (recursively) in a background thread.
    Returns the Observer instance so the caller can .stop() it on shutdown.
    """
    if not os.path.isdir(path):
        print(f"[file_monitor] Watch path does not exist: {path}")
        return None

    handler = NormalizingEventHandler()
    observer = Observer()
    observer.schedule(handler, path, recursive=True)
    observer.start()
    print(f"[file_monitor] Watching: {path}")
    return observer
