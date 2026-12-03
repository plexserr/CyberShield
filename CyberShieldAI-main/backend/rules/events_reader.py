"""
rules/events_reader.py — Offline/reference event reader

Offline JSONL reader retained only for local tests and reference. MongoDB
is the authoritative runtime source; use ``MongoEventStream`` from
``mongo_reader.py`` in production.

This module deliberately exposes a small, backend-agnostic interface
(read_all / read_new) so that swapping the underlying source to MongoDB
later — once that's confirmed wired end-to-end — only requires changing
this one file, not the rule engine or anything that calls it.

Incremental reads use a persisted byte-offset sidecar file so a
continuously-running rule engine (Day 6) doesn't re-parse the whole
file on every poll, and doesn't lose its place across restarts.
"""

import json
from pathlib import Path


class EventStream:
    def __init__(self, jsonl_path: str | Path, offset_path: str | Path | None = None):
        self.jsonl_path = Path(jsonl_path)
        self.offset_path = Path(offset_path) if offset_path else self.jsonl_path.with_suffix(".offset")

    def _read_offset(self) -> int:
        if self.offset_path.exists():
            try:
                return int(self.offset_path.read_text().strip())
            except ValueError:
                return 0
        return 0

    def _write_offset(self, offset: int):
        self.offset_path.write_text(str(offset))

    @staticmethod
    def _parse_lines(lines: list[str]) -> list[dict]:
        events = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as e:
                # Don't let one malformed line kill the whole read — log and skip.
                print(f"[events_reader] Skipped malformed JSONL line: {e}")
        return events

    def read_all(self) -> list[dict]:
        """Read every event in the file, from the start. Useful for one-off testing/backfills."""
        if not self.jsonl_path.exists():
            print(f"[events_reader] No file at {self.jsonl_path} yet — returning empty list.")
            return []
        with open(self.jsonl_path, "r", encoding="utf-8") as f:
            return self._parse_lines(f.readlines())

    def read_new(self) -> tuple[list[dict], int]:
        """
        Read only events appended since the last call (tracked via a persisted
        byte offset). This is what the continuously-running engine (Day 6) uses.
        Returns (events, new_offset) tuple.
        Caller must persist the offset after successful processing by calling acknowledge().
        """
        if not self.jsonl_path.exists():
            return [], self._read_offset()

        offset = self._read_offset()

        with open(self.jsonl_path, "r", encoding="utf-8") as f:
            f.seek(offset)
            new_lines = f.readlines()
            new_offset = f.tell()

        return self._parse_lines(new_lines), new_offset

    def acknowledge(self, offset: int) -> None:
        """Persist the offset after successful event processing."""
        self._write_offset(offset)

    def reset(self):
        """Reset the offset to zero, e.g. for re-running the engine against full history."""
        self._write_offset(0)


if __name__ == "__main__":
    # Quick manual test: python events_reader.py
    stream = EventStream("../../data/events.jsonl")
    all_events = stream.read_all()
    print(f"Total events in file: {len(all_events)}")
    if all_events:
        print("Most recent event:", all_events[-1])
