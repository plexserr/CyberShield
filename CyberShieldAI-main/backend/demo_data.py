"""Generate clearly marked synthetic CyberShieldAI events for demos.

This module never reads or creates Windows Event Log records. It creates
schema-valid demo events directly in MongoDB so presentations work without
administrator privileges.
"""

from __future__ import annotations

import argparse
import logging
import time
from pathlib import Path

try:
    from .correlation import correlate_pending
    from .models import init_db, insert_alert, insert_event
    from .rules.engine import RuleEngine
    from .schema import make_event
except ImportError:
    from correlation import correlate_pending
    from models import init_db, insert_alert, insert_event
    from rules.engine import RuleEngine
    from schema import make_event

logger = logging.getLogger(__name__)
DEMO_HOST = "DEMO-HOST"


def make_demo_events() -> list[dict]:
    """Build one synthetic incident scenario across every event source."""
    return [
        make_event(
            "process",
            "process_start",
            {
                "pid": 6201,
                "ppid": 4100,
                "name": "winword.exe",
                "parent_name": "explorer.exe",
                "username": "demo-user",
                "exe": r"C:\Synthetic\Office\winword.exe",
                "cmdline": "winword.exe quarterly-report.docx",
                "created": None,
            },
            raw="SYNTHETIC DEMO: Office process",
            host=DEMO_HOST,
        ),
        make_event(
            "process",
            "process_start",
            {
                "pid": 6201,
                "ppid": 4100,
                "name": "powershell.exe",
                "parent_name": "winword.exe",
                "username": "demo-user",
                "exe": r"C:\Synthetic\System32\powershell.exe",
                "cmdline": "powershell.exe -enc ZGVtbw==",
                "created": None,
            },
            raw="SYNTHETIC DEMO: Office spawns PowerShell",
            host=DEMO_HOST,
        ),
        make_event(
            "eventlog",
            "eventlog_entry",
            {
                "event_id": 4625,
                "source_name": "Microsoft-Windows-Security-Auditing",
                "event_type": "Audit Failure",
                "time_generated": None,
                "category": "Logon",
                "computer_name": DEMO_HOST,
                "log_type": "Security",
                "message": "Synthetic failed logon for demonstration",
            },
            raw="SYNTHETIC DEMO: Windows Event ID 4625",
            host=DEMO_HOST,
        ),
        make_event(
            "eventlog",
            "eventlog_entry",
            {
                "event_id": 4698,
                "source_name": "Microsoft-Windows-Security-Auditing",
                "event_type": "Information",
                "time_generated": None,
                "category": "Scheduled Task",
                "computer_name": DEMO_HOST,
                "log_type": "Security",
                "message": "Synthetic scheduled task creation",
            },
            raw="SYNTHETIC DEMO: Windows Event ID 4698",
            host=DEMO_HOST,
        ),
        make_event(
            "network",
            "connection",
            {
                "pid": 6201,
                "process_name": "synthetic-agent.exe",
                "local_addr": "10.0.0.50:51000",
                "remote_addr": "192.0.2.44:4444",
                "status": "ESTABLISHED",
            },
            raw="SYNTHETIC DEMO: outbound connection to 4444",
            host=DEMO_HOST,
        ),
        make_event(
            "filesystem",
            "file_created",
            {
                "path": r"C:\Synthetic\Downloads\invoice.pdf.exe",
                "is_directory": False,
            },
            raw="SYNTHETIC DEMO: double-extension executable",
            host=DEMO_HOST,
        ),
        make_event(
            "upload_log",
            "log_line",
            {
                "log_timestamp": "Dec 3 20:00:00",
                "log_host": "DEMO-SERVER",
                "process": "sshd",
                "pid": "6201",
                "message": "Failed password for root",
            },
            raw="SYNTHETIC DEMO: Failed password for root",
            host=DEMO_HOST,
        ),
        make_event(
            "upload_url",
            "url_check",
            {
                "url": "http://192.0.2.44/login-secure-update-paypal",
                "hostname": "192.0.2.44",
                "risk_score": 70,
                "severity": "Critical",
                "reasons": ["Synthetic demo: raw IP", "Synthetic demo: brand-like login URL"],
            },
            raw="SYNTHETIC DEMO: suspicious URL",
            host=DEMO_HOST,
        ),
        make_event(
            "upload_email",
            "email_header",
            {
                "subject": "Urgent: verify your account now",
                "from": '"PayPal Support" <security@paypa1-verify.ru>',
                "reply_to": "billing@totally-legit-refunds.ru",
                "return_path": "<bounce@totally-legit-refunds.ru>",
                "from_domain": "paypa1-verify.ru",
                "reply_domain": "totally-legit-refunds.ru",
                "risk_score": 85,
                "severity": "Critical",
                "reasons": ["Synthetic demo: SPF/DKIM/DMARC indicators", "Synthetic demo: domain mismatch"],
            },
            raw="SYNTHETIC DEMO: phishing email headers",
            host=DEMO_HOST,
        ),
    ]


def inject_demo_scenario(rules_path: str | Path = "backend/rules/rules.yaml") -> tuple[int, int, int]:
    """Persist the synthetic events, evaluate them, and correlate new alerts."""
    engine = RuleEngine(rules_path)
    events = make_demo_events()
    alert_count = 0

    for event in events:
        insert_event(event)
        for alert in engine.evaluate(event):
            if insert_alert(alert):
                alert_count += 1

    incident_count = correlate_pending()
    return len(events), alert_count, incident_count


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate synthetic demo events without requiring Windows Event Log administrator access"
    )
    parser.add_argument("--interval", type=float, default=0.0,
                        help="Repeat the scenario every N seconds; 0 runs once")
    parser.add_argument("--rules", default="backend/rules/rules.yaml")
    args = parser.parse_args()

    if args.interval < 0:
        parser.error("--interval must be zero or greater")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    init_db()

    try:
        while True:
            events, alerts, incidents = inject_demo_scenario(args.rules)
            logger.info(
                "Injected %d synthetic events, created %d alerts, assigned %d pending alerts",
                events,
                alerts,
                incidents,
            )
            if args.interval == 0:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        logger.info("Synthetic demo stopped")


if __name__ == "__main__":
    main()
