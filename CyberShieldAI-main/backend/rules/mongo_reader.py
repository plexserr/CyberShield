"""MongoDB-backed event stream for the detection engine.

MongoDB is CyberShieldAI's authoritative event source. ``read_new`` uses the
Mongo ObjectId as a durable watermark, allowing the engine to resume without
reprocessing events after a restart.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
import logging

from bson import ObjectId
from bson.errors import InvalidId
from pymongo import ASCENDING

try:
    from ..models import _get_db
except ImportError:
    from models import _get_db

logger = logging.getLogger(__name__)


class MongoEventStream:
    """Read all events or only newly inserted events from MongoDB."""

    def __init__(self, watermark_path: str | Path = "data/rule_engine.watermark"):
        self.watermark_path = Path(watermark_path)

    def _read_watermark(self) -> ObjectId | None:
        if not self.watermark_path.exists():
            return None
        try:
            return ObjectId(self.watermark_path.read_text(encoding="utf-8").strip())
        except (OSError, TypeError, ValueError, InvalidId, UnicodeError) as exc:
            raise RuntimeError(
                f"Invalid Mongo event watermark at {self.watermark_path}; "
                "delete it or call reset() before continuing"
            ) from exc

    def _write_watermark(self, watermark: ObjectId) -> None:
        self.watermark_path.parent.mkdir(parents=True, exist_ok=True)
        self.watermark_path.write_text(str(watermark), encoding="utf-8")

    def read_all(self) -> list[dict[str, Any]]:
        cursor = _get_db()["events"].find({}).sort("_id", ASCENDING)
        return [dict(document) for document in cursor]

    def read_new(self) -> tuple[list[dict[str, Any]], ObjectId | None]:
        """
        Read new events since the last watermark.
        Returns (events, new_watermark) tuple.
        Caller must persist the watermark after successful processing by calling acknowledge().
        """
        watermark = self._read_watermark()
        query = {"_id": {"$gt": watermark}} if watermark else {}
        documents = [
            dict(document)
            for document in _get_db()["events"].find(query).sort("_id", ASCENDING)
        ]
        new_watermark = documents[-1]["_id"] if documents else None
        return documents, new_watermark

    def acknowledge(self, watermark: ObjectId | None) -> None:
        """Persist the watermark after successful event processing."""
        if watermark is not None:
            self._write_watermark(watermark)

    def reset(self) -> None:
        """Clear the incremental-read watermark for a full replay."""
        if self.watermark_path.exists():
            self.watermark_path.unlink()
