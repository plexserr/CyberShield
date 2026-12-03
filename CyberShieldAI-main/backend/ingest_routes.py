"""
ingest_routes.py
------------------
Flask Blueprint exposing the three upload endpoints from the roadmap:

    POST /upload/log    - multipart file upload (log file)
    POST /upload/url     - JSON body: {"url": "..."}
    POST /upload/email   - multipart file upload (.eml file)

All three return normalized schema event(s) as JSON and persist them to
MongoDB, the authoritative event store.

HOW TO WIRE THIS INTO app.py (one line, ask whoever owns app.py):

    from ingest_routes import ingest_bp
    app.register_blueprint(ingest_bp)

That's it — no other changes needed to app.py.

Manual test (once Flask is running):
    curl -X POST -F "file=@../data/sample_data/sample_log.txt" http://localhost:5000/upload/log
    curl -X POST -H "Content-Type: application/json" -d "{\"url\":\"http://192.168.1.5/login-paypal\"}" http://localhost:5000/upload/url
    curl -X POST -F "file=@../data/sample_data/sample_email.eml" http://localhost:5000/upload/email
"""

import os
import tempfile
import logging

from flask import Blueprint, jsonify, request
from werkzeug.exceptions import RequestEntityTooLarge

try:
    from .ingest.log_parser import parse_log_file
    from .ingest.url_analyzer import make_url_event
    from .ingest.email_analyzer import make_email_event
    from .models import insert_event
except ImportError:
    from ingest.log_parser import parse_log_file
    from ingest.url_analyzer import make_url_event
    from ingest.email_analyzer import make_email_event
    from models import insert_event

logger = logging.getLogger(__name__)

ingest_bp = Blueprint("ingest", __name__)

ALLOWED_LOG_EXTENSIONS = {".txt", ".log", ".csv"}
ALLOWED_EMAIL_EXTENSIONS = {".eml"}
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB — plenty for a log/email file in a demo


@ingest_bp.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(e):
    return jsonify({"error": f"Upload exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit"}), 413


def _save_upload_to_temp(file_storage, allowed_extensions):
    """
    Save an uploaded file to a temp path safely. Returns the path, or
    raises ValueError if the extension isn't allowed. Caller is
    responsible for deleting the temp file afterwards.

    Note: MAX_CONTENT_LENGTH is enforced at the Flask app level for early rejection.
    This function still validates size as a secondary check.
    """
    filename = file_storage.filename or ""
    ext = os.path.splitext(filename)[1].lower()
    if ext not in allowed_extensions:
        raise ValueError(f"Unsupported file type '{ext}'. Allowed: {allowed_extensions}")

    fd, temp_path = tempfile.mkstemp(suffix=ext)
    os.close(fd)
    try:
        file_storage.save(temp_path)
    except Exception:
        try:
            os.remove(temp_path)
        except OSError:
            logger.warning("Could not remove failed temporary upload: %s", temp_path, exc_info=True)
        raise
    # Secondary size check (primary enforcement is via Flask's MAX_CONTENT_LENGTH)
    if os.path.getsize(temp_path) > MAX_UPLOAD_BYTES:
        os.remove(temp_path)
        raise ValueError(f"Upload exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit")
    return temp_path


@ingest_bp.route("/upload/log", methods=["POST"])
def upload_log():
    if "file" not in request.files:
        return jsonify({"error": "No file provided (expected form field 'file')"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "Empty filename"}), 400

    try:
        temp_path = _save_upload_to_temp(file, ALLOWED_LOG_EXTENSIONS)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    try:
        events = parse_log_file(temp_path)
        # Validate all events before inserting any (atomic batch validation)
        try:
            from .schema import validate_event
        except ImportError:
            from schema import validate_event
        for i, ev in enumerate(events):
            valid, reason = validate_event(ev)
            if not valid:
                return jsonify({"error": f"Event {i} validation failed: {reason}"}), 400
        # All events validated; now insert them
        for ev in events:
            insert_event(ev)
        return jsonify({"count": len(events), "events": events}), 200
    except Exception as e:
        logger.exception("Failed to parse uploaded log")
        return jsonify({"error": "Failed to process log upload"}), 500
    finally:
        try:
            os.remove(temp_path)
        except OSError:
            logger.warning("Could not remove temporary log upload: %s", temp_path, exc_info=True)


@ingest_bp.route("/upload/url", methods=["POST"])
def upload_url():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "JSON body must be an object containing 'url'"}), 400
    url = data.get("url")
    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "'url' must be a non-empty string"}), 400

    try:
        ev = make_url_event(url)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    try:
        insert_event(ev)
        return jsonify(ev), 200
    except Exception:
        logger.exception("Failed to persist uploaded URL event")
        return jsonify({"error": "Failed to process URL"}), 500


@ingest_bp.route("/upload/email", methods=["POST"])
def upload_email():
    if "file" not in request.files:
        return jsonify({"error": "No file provided (expected form field 'file')"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "Empty filename"}), 400

    try:
        temp_path = _save_upload_to_temp(file, ALLOWED_EMAIL_EXTENSIONS)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    try:
        ev = make_email_event(temp_path)
        insert_event(ev)
        return jsonify(ev), 200
    except Exception as e:
        logger.exception("Failed to analyze uploaded email")
        return jsonify({"error": "Failed to process email upload"}), 500
    finally:
        try:
            os.remove(temp_path)
        except OSError:
            logger.warning("Could not remove temporary email upload: %s", temp_path, exc_info=True)
