"""
collectors/eventlog_monitor.py
---------------------------------
Reads NEW entries from Windows Event Logs (Security, System) since the
last poll, using pywin32's win32evtlog module.

IMPORTANT: Reading the Security log usually requires the terminal to be
run as Administrator. If access is denied, this collector will print a
warning and simply return no events for that log rather than crashing —
so the rest of your pipeline (process/network/filesystem) keeps working
even if Event Log access isn't available on a given machine.
"""

import sys
from pathlib import Path

import win32evtlog
import win32evtlogutil
import win32con

# Allow this collector to be executed directly from the project root.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from ..schema import make_event
except ImportError:
    from schema import make_event

# Which logs to watch. Start small — you can add "Application" etc. later.
WATCHED_LOGS = ["Security", "System"]

# Tracks the last record number we've already processed, per log name.
_last_record_number = {}


def _read_new_records(log_name: str):
    """
    Read event log records newer than the last one we've seen for this log.
    Returns a list of raw win32 event objects.
    """
    global _last_record_number

    try:
        handle = win32evtlog.OpenEventLog(None, log_name)
    except Exception as e:
        print(f"[eventlog_monitor] Could not open '{log_name}' log: {e}")
        return []

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    new_records = []

    try:
        last_seen = _last_record_number.get(log_name)

        # Establish a baseline before collecting, avoiding a historical-log
        # backfill that would be mislabelled as newly observed telemetry.
        if last_seen is None:
            events = win32evtlog.ReadEventLog(handle, flags, 0)
            if events:
                _last_record_number[log_name] = events[0].RecordNumber
            return []

        while True:
            events = win32evtlog.ReadEventLog(handle, flags, 0)
            if not events:
                break

            # Detect if record numbers have reset below the last_seen watermark.
            # This can happen if the event log wraps or is cleared.
            if events and last_seen is not None:
                max_record_in_batch = max(e.RecordNumber for e in events)
                if max_record_in_batch < last_seen:
                    # Reset detected: reinitialize the watermark and process this batch as new
                    _last_record_number[log_name] = max_record_in_batch
                    new_records.extend(events)
                    break

            stop = False
            for event in events:
                if last_seen is not None and event.RecordNumber <= last_seen:
                    stop = True
                    break
                new_records.append(event)

            if stop:
                break

        if new_records:
            # RecordNumber increases over time; track the highest one we've seen
            _last_record_number[log_name] = max(e.RecordNumber for e in new_records)
    finally:
        win32evtlog.CloseEventLog(handle)

    return new_records


def _event_to_details(event, log_name):
    try:
        message = win32evtlogutil.SafeFormatMessage(event, log_name)
    except Exception:
        message = None

    return {
        "event_id": event.EventID & 0xFFFF,  # mask off severity bits
        "source_name": event.SourceName,
        "event_type": event.EventType,
        "time_generated": event.TimeGenerated.isoformat() if event.TimeGenerated else None,
        "category": event.EventCategory,
        "computer_name": event.ComputerName,
        "log_type": log_name,
        "message": message,
    }


def poll():
    """
    Poll all watched logs for new records since the last poll.
    Returns a list of normalized events.
    """
    all_events = []

    for log_name in WATCHED_LOGS:
        records = _read_new_records(log_name)
        for record in records:
            details = _event_to_details(record, log_name)
            all_events.append(
                make_event(
                    source="eventlog",
                    type_="eventlog_entry",
                    details=details,
                    raw=details.get("message"),
                )
            )

    return all_events
