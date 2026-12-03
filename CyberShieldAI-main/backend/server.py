"""Start the synthetic demo pipeline and dashboard with one command."""

from __future__ import annotations

import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Callable

logger = logging.getLogger(__name__)


def configure_environment() -> None:
    """Set safe defaults for the one-command, synthetic-only demo."""
    synthetic_db = os.environ.get(
        "CYBERSHIELD_SYNTHETIC_DB",
        "cybershield_synthetic_live",
    )
    if synthetic_db == "cybershield_live_demo":
        raise ValueError("Synthetic demo database must not be the live telemetry database")

    os.environ["MONGO_DB"] = synthetic_db
    os.environ["APP_PORT"] = "5000"
    os.environ.setdefault("DEMO_USERNAME", "admin")
    os.environ.setdefault("DEMO_PASSWORD", "1234")


def _run_worker(name: str, target: Callable, **kwargs) -> None:
    try:
        target(**kwargs)
    except Exception:
        logger.exception("%s worker stopped unexpectedly", name)


def main() -> None:
    configure_environment()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    from .app import app
    from .detection_runner import run as run_detection
    from .synthetic_live_runner import run as run_synthetic

    watermark_path = str(
        Path(tempfile.gettempdir()) / "cybershield-synthetic-live.watermark"
    )
    workers = (
        threading.Thread(
            target=_run_worker,
            args=("synthetic telemetry", run_synthetic),
            kwargs={"interval": 8.0},
            daemon=True,
            name="synthetic-telemetry",
        ),
        threading.Thread(
            target=_run_worker,
            args=("detection", run_detection),
            kwargs={"interval": 2.0, "watermark_path": watermark_path},
            daemon=True,
            name="detection",
        ),
    )
    for worker in workers:
        worker.start()

    logger.info("Starting synthetic dashboard at http://127.0.0.1:5000/")
    app.run(host="127.0.0.1", port=5000, use_reloader=False)


if __name__ == "__main__":
    main()
