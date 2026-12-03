"""Generate clearly labeled, harmless telemetry for the synthetic live demo."""

from __future__ import annotations

import argparse
import logging
import math
import time

try:
    from .models import init_db, insert_event
    from .schema import make_event
except ImportError:
    from models import init_db, insert_event
    from schema import make_event

logger = logging.getLogger(__name__)
DEMO_HOST = "SYNTHETIC-LIVE-HOST"


def make_synthetic_live_events(cycle: int) -> list[dict]:
    """Create one harmless mixed batch of expected-benign and rule-matching events."""
    if cycle < 1:
        raise ValueError("cycle must be greater than zero")

    marker = f"SYNTHETIC LIVE: cycle {cycle}"
    suspicious_pid = 76000 + cycle
    return [
        make_event(
            "process",
            "process_start",
            {
                "pid": 74000 + cycle,
                "ppid": 4000,
                "name": "powershell.exe",
                "parent_name": "explorer.exe",
                "username": "demo-user",
                "exe": r"C:\Synthetic\System32\WindowsPowerShell\v1.0\powershell.exe",
                "cmdline": "powershell.exe -NoProfile -Command Get-Process",
                "demo_entity": "benign-powershell",
                "demo_classification": "safe",
            },
            raw=f"{marker} | safe process scenario",
            host=DEMO_HOST,
        ),
        make_event(
            "network",
            "connection",
            {
                "pid": 74001 + cycle,
                "process_name": "demo-browser.exe",
                "local_addr": f"192.0.2.10:{51000 + cycle}",
                "remote_addr": "198.51.100.25:443",
                "status": "ESTABLISHED",
                "demo_entity": "benign-web-connection",
                "demo_classification": "safe",
            },
            raw=f"{marker} | safe HTTPS connection scenario",
            host=DEMO_HOST,
        ),
        make_event(
            "process",
            "process_start",
            {
                "pid": suspicious_pid,
                "ppid": 4100,
                "name": "powershell.exe",
                "parent_name": "winword.exe",
                "username": "demo-user",
                "exe": r"C:\Synthetic\System32\WindowsPowerShell\v1.0\powershell.exe",
                "cmdline": "powershell.exe -NoProfile -Command Write-Output synthetic-demo",
                "demo_entity": "simulated-office-child-process",
                "demo_classification": "suspicious",
            },
            raw=f"{marker} | simulated suspicious process lineage; nothing was executed",
            host=DEMO_HOST,
        ),
        make_event(
            "network",
            "connection",
            {
                "pid": suspicious_pid,
                "process_name": "simulated-agent.exe",
                "local_addr": f"192.0.2.10:{52000 + cycle}",
                "remote_addr": "192.0.2.44:4444",
                "status": "ESTABLISHED",
                "demo_entity": "simulated-suspicious-connection",
                "demo_classification": "suspicious",
            },
            raw=f"{marker} | simulated suspicious destination; no connection was made",
            host=DEMO_HOST,
        ),
    ]


def emit_cycle(cycle: int) -> int:
    """Persist one synthetic mixed-telemetry cycle."""
    events = make_synthetic_live_events(cycle)
    for event in events:
        insert_event(event)
    return len(events)


def run(interval: float = 8.0, cycles: int | None = None) -> None:
    """Keep emitting synthetic telemetry until interrupted or cycles complete."""
    if not math.isfinite(interval) or interval <= 0:
        raise ValueError("interval must be finite and greater than zero")
    if cycles is not None and cycles <= 0:
        raise ValueError("cycles must be greater than zero")

    init_db()
    cycle = 0
    try:
        while cycles is None or cycle < cycles:
            cycle += 1
            emitted = emit_cycle(cycle)
            logger.info("Emitted %d clearly labeled synthetic events in cycle %d", emitted, cycle)
            if cycles is None or cycle < cycles:
                time.sleep(interval)
    except KeyboardInterrupt:
        logger.info("Synthetic live telemetry stopped")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Continuously emit harmless synthetic live-demo events; no process or connection is created"
    )
    parser.add_argument("--interval", type=float, default=8.0, help="Seconds between event batches (default: 8)")
    parser.add_argument("--cycles", type=int, help="Stop after this many batches; defaults to continuous")
    args = parser.parse_args()
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("--interval must be finite and greater than zero")
    if args.cycles is not None and args.cycles <= 0:
        parser.error("--cycles must be greater than zero")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    run(args.interval, args.cycles)


if __name__ == "__main__":
    main()
