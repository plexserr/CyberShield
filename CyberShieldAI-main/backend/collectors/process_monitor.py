"""
collectors/process_monitor.py
------------------------------
Polls running processes and emits normalized events for processes that
START or STOP between polls (diff-based). Supports parent-child relationships
and snapshots needed by the main application.
"""

from datetime import datetime, timezone
import sys
from pathlib import Path

import psutil

# Allow this collector to be executed directly from the project root.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from ..schema import make_event
except ImportError:
    from schema import make_event


def get_process_snapshot():
    """
    Return a dict of currently running processes with key details,
    including parent pid/name for lineage-based rules.
    Used by app.py / system-snapshot endpoint.
    """
    processes = {}
    for proc in psutil.process_iter(
        ["pid", "ppid", "name", "username", "create_time",
         "cpu_percent", "memory_percent", "exe", "cmdline"]
    ):
        try:
            info = proc.info
            processes[info["pid"]] = {
                "pid": info["pid"],
                "ppid": info["ppid"],
                "name": info["name"],
                "username": info["username"],
                "exe": info["exe"],
                "cmdline": " ".join(info["cmdline"]) if info["cmdline"] else None,
                "created": datetime.fromtimestamp(
                    info["create_time"], tz=timezone.utc
                ).isoformat() if info["create_time"] else None,
                "cpu_percent": info["cpu_percent"],
                "memory_percent": round(info["memory_percent"], 2)
                if info["memory_percent"] else None,
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return processes


def _snapshot():
    """Return {(pid, create_time): info_dict} for internal polling.

    The creation time makes a process identity stable across Windows PID
    reuse, so a newly started process cannot be mistaken for its predecessor.
    """
    snap = {}
    for proc in psutil.process_iter(["pid", "name", "username", "ppid", "exe", "cmdline", "create_time"]):
        try:
            info = proc.info
            identity = (info["pid"], info.get("create_time"))
            snap[identity] = info
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return snap


def poll(previous_snapshot: dict):
    """
    Compare current process snapshot to the previous one.
    Returns (events, current_snapshot) so the caller can pass current_snapshot
    back in on the next poll.
    """
    current_snapshot = _snapshot()
    events = []

    previous_ids = set(previous_snapshot.keys())
    current_ids = set(current_snapshot.keys())

    started_ids = current_ids - previous_ids
    stopped_ids = previous_ids - current_ids
    current_by_pid = {info.get("pid"): info for info in current_snapshot.values()}

    for identity in started_ids:
        info = current_snapshot[identity]
        parent = current_by_pid.get(info.get("ppid"))
        events.append(
            make_event(
                source="process",
                type_="process_start",
                details={
                    "pid": info.get("pid"),
                    "name": info.get("name"),
                    "username": info.get("username"),
                    "ppid": info.get("ppid"),
                    "parent_name": parent.get("name") if parent else None,
                    "exe": info.get("exe"),
                    "cmdline": " ".join(info["cmdline"]) if info.get("cmdline") else None,
                    "created": datetime.fromtimestamp(
                        info["create_time"], tz=timezone.utc
                    ).isoformat() if info.get("create_time") else None,
                },
            )
        )

    for identity in stopped_ids:
        info = previous_snapshot[identity]
        events.append(
            make_event(
                source="process",
                type_="process_end",
                details={
                    "pid": info.get("pid"),
                    "name": info.get("name"),
                    "username": info.get("username"),
                    "ppid": info.get("ppid"),
                    "parent_name": None,
                    "exe": info.get("exe"),
                    "cmdline": " ".join(info["cmdline"]) if info.get("cmdline") else None,
                    "created": datetime.fromtimestamp(
                        info["create_time"], tz=timezone.utc
                    ).isoformat() if info.get("create_time") else None,
                },
            )
        )

    return events, current_snapshot
