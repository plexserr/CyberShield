"""
collectors/network_monitor.py
-------------------------------
Polls active network connections and emits events for NEW connections
that weren't present in the previous poll. (We deliberately don't emit
"closed" events for every connection — that's extremely noisy and low
value; new outbound connections are what the rule engine cares about.)
"""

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


def _connection_key(conn):
    """Build a stable identifier for a connection so we can diff snapshots."""
    laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None
    raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None
    # Status changes are updates to the same socket, not new connections.
    return (conn.pid, laddr, raddr)


def _snapshot():
    """Return {connection_key: details_dict} for current connections."""
    snap = {}
    try:
        for conn in psutil.net_connections(kind="inet"):
            key = _connection_key(conn)
            
            # Optionally grab process name if available from HEAD version
            proc_name = None
            if conn.pid:
                try:
                    proc_name = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = None

            snap[key] = {
                "pid": conn.pid,
                "process_name": proc_name,
                "local_addr": key[1],
                "remote_addr": key[2],
                "status": conn.status,
            }
    except psutil.AccessDenied:
        print(
            "[network_monitor] Access denied reading connections. "
            "Run terminal as Administrator for full visibility."
        )
    return snap


def poll(previous_snapshot: dict):
    """
    Compare current connection snapshot to the previous one.
    Returns (events, current_snapshot).
    """
    current_snapshot = _snapshot()
    events = []

    previous_keys = set(previous_snapshot.keys())
    current_keys = set(current_snapshot.keys())
    new_keys = current_keys - previous_keys

    for key in new_keys:
        details = current_snapshot[key]
        # Only care about connections that actually have a remote address —
        # skip pure listening sockets with no remote peer, they're just noise.
        if details["remote_addr"]:
            events.append(
                make_event(
                    source="network",
                    type_="connection",
                    details=details,
                )
            )

    return events, current_snapshot
