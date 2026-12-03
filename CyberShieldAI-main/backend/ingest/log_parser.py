"""
ingest/log_parser.py
-----------------------
Parses an uploaded log file into normalized schema events. Supports
three common formats for the MVP (don't over-engineer beyond these,
per the roadmap):

  1. Syslog-style:  "<timestamp> <host> <process>[pid]: <message>"
  2. CSV:            first row is a header, one event per row
  3. Plain text:      one log line = one event, no structure assumed

Usage (standalone sanity check):
    python -m ingest.log_parser sample_data/sample_log.txt
"""

import csv
import re
import sys

try:
    from ..schema import make_event
except ImportError:
    sys.path.append("..")
    from schema import make_event

# Matches: "Aug  3 10:03:11 myhost sshd[1234]: message text here"
_SYSLOG_RE = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>\S+?)(\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)


def parse_syslog_line(line):
    """Parse one syslog-style line into a details dict, or None if it
    doesn't match the expected pattern."""
    match = _SYSLOG_RE.match(line.strip())
    if not match:
        return None
    groups = match.groupdict()
    return {
        "log_timestamp": groups["timestamp"],
        "log_host": groups["host"],
        "process": groups["process"],
        "pid": groups["pid"],
        "message": groups["message"],
    }


def parse_log_file(filepath, fmt="auto"):
    """
    Parse a log file into a list of normalized events.

    fmt: "syslog" | "csv" | "plain" | "auto"
         "auto" tries syslog first, falls back to plain text per line.
    """
    events = []

    if fmt == "csv" or (fmt == "auto" and filepath.lower().endswith(".csv")):
        with open(filepath, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            for row in reader:
                # Preserve original CSV record as comma-separated values for raw field
                raw_csv = ",".join(f'"{v}"' if "," in str(v) or '"' in str(v) else str(v) for v in row.values())
                events.append(make_event(
                    source="upload_log",
                    type_="log_line",
                    details=dict(row),
                    raw=raw_csv,
                ))
        return events

    with open(filepath, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue

            parsed = parse_syslog_line(line) if fmt in ("syslog", "auto") else None
            if parsed:
                events.append(make_event(
                    source="upload_log",
                    type_="log_line",
                    details=parsed,
                    raw=line,
                ))
            else:
                # plain text fallback: whole line as the message
                events.append(make_event(
                    source="upload_log",
                    type_="log_line",
                    details={"message": line},
                    raw=line,
                ))

    return events


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "sample_data/sample_log.txt"
    result = parse_log_file(path)
    print(f"Parsed {len(result)} events from {path}")
    for ev in result[:5]:
        print(" ", ev["details"])