"""
app.py
------
Flask backend for CyberShieldAI.

- GET /                    -> health check
- GET /api/system-snapshot -> live one-shot snapshot
- GET /api/events          -> stored, normalized events from the DB
- GET /api/alerts          -> persisted rule alerts with filters

Run the collector separately, in its own terminal:
    python collector_runner.py

Then run this app in another terminal:
    python app.py
"""

import hmac
import os
import secrets
from datetime import timedelta
from urllib.parse import urlsplit

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
try:
    from .ai_summary import generate_synthetic_summary
    from .models import MONGO_DB_NAME, _get_db, get_alerts, get_events, get_incidents, init_db
    from .schema import VALID_SOURCES
    from .collectors.process_monitor import _snapshot as process_snapshot
    from .collectors.network_monitor import _snapshot as network_snapshot
    from .ingest_routes import ingest_bp, MAX_UPLOAD_BYTES
except ImportError:
    from ai_summary import generate_synthetic_summary
    from models import MONGO_DB_NAME, _get_db, get_alerts, get_events, get_incidents, init_db
    from schema import VALID_SOURCES
    from collectors.process_monitor import _snapshot as process_snapshot
    from collectors.network_monitor import _snapshot as network_snapshot
    from ingest_routes import ingest_bp, MAX_UPLOAD_BYTES

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = MAX_UPLOAD_BYTES
DEMO_USERNAME = os.environ.get("DEMO_USERNAME", "admin")
DEMO_PASSWORD = os.environ.get("DEMO_PASSWORD")
if not DEMO_PASSWORD:
    raise RuntimeError("Set DEMO_PASSWORD before starting the CyberShieldAI web app")

app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
APP_PORT = int(os.environ.get("APP_PORT", "5000"))
app.config.update(
    SESSION_COOKIE_NAME=f"cybershield_session_{APP_PORT}",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)
init_db()  # make sure the DB/table exists even if collector_runner hasn't run yet

app.register_blueprint(ingest_bp)


def _secure_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _safe_next_path(target: str | None) -> str:
    if target:
        parsed = urlsplit(target)
        if target.startswith("/") and not target.startswith("//") and not parsed.netloc and not parsed.scheme:
            return target
    return "/live" if APP_PORT == 5001 else "/"


def _render_login(error: str | None, status: int, next_path: str | None):
    token = secrets.token_urlsafe(32)
    response = app.make_response(
        render_template(
            "login.html",
            csrf_token=token,
            mode_label="Live telemetry" if APP_PORT == 5001 else "Synthetic live simulation",
            error=error,
            next_path=_safe_next_path(next_path),
        )
    )
    response.status_code = status
    response.set_cookie(
        f"cybershield_login_csrf_{APP_PORT}",
        token,
        httponly=True,
        samesite="Lax",
        path="/",
    )
    return response


@app.before_request
def require_login_and_csrf():
    if request.endpoint in {"login", "favicon"}:
        return None

    if not session.get("authenticated"):
        if request.path.startswith(("/api/", "/upload/")):
            return jsonify({"error": "Authentication required"}), 401
        return redirect(url_for("login", next=request.full_path.rstrip("?")))

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("csrf_token", "")
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not expected or not hmac.compare_digest(expected, supplied):
            return jsonify({"error": "Invalid or missing CSRF token"}), 403
    return None


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        expected_token = request.cookies.get(f"cybershield_login_csrf_{APP_PORT}", "")
        supplied_token = request.form.get("csrf_token", "")
        if not expected_token or not hmac.compare_digest(expected_token, supplied_token):
            return _render_login(
                "Login form expired. Please try again.",
                403,
                request.form.get("next"),
            )

        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if _secure_equals(username, DEMO_USERNAME) and _secure_equals(password, DEMO_PASSWORD):
            session.clear()
            session["authenticated"] = True
            session["csrf_token"] = secrets.token_urlsafe(32)
            session.permanent = True
            return redirect(_safe_next_path(request.form.get("next")))

        return _render_login(
            "Invalid username or password.",
            401,
            request.form.get("next"),
        )

    if session.get("authenticated"):
        return redirect(_safe_next_path(request.args.get("next")))
    return _render_login(None, 200, request.args.get("next"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/favicon.ico")
def favicon():
    return "", 204


@app.route("/")
def index():
    if APP_PORT == 5001:
        return redirect("/live")
    alternate_port = 5001 if APP_PORT == 5000 else 5000
    return render_template(
        "dashboard.html",
        demo_mode=True,
        alternate_dashboard_url=f"http://127.0.0.1:{alternate_port}/live",
        csrf_token=session["csrf_token"],
        dashboard_label="Synthetic live simulation",
    )

@app.route("/live")
def live_dashboard():
    if APP_PORT != 5001:
        return redirect("http://127.0.0.1:5001/live")
    alternate_port = 5000 if APP_PORT == 5001 else APP_PORT
    return render_template(
        "dashboard.html",
        demo_mode=False,
        alternate_dashboard_url=f"http://127.0.0.1:{alternate_port}/",
        csrf_token=session["csrf_token"],
        dashboard_label="Live telemetry",
    )

@app.route("/health")
def health():
    return jsonify({"status": "ok", "message": "CyberShieldAI backend is running"})


@app.route("/api/system-snapshot")
def system_snapshot():
    """Live one-shot snapshot — returns the current process list and network connections."""
    return jsonify(
        {
            "processes": list(process_snapshot().values()),
            "connections": list(network_snapshot().values()),
        }
    )


@app.route("/api/events")
def events():
    """
    Return stored normalized events from the DB.

    Query params:
        limit  - max number of events to return (default 100)
        source - optional source from schema.VALID_SOURCES
    """
    limit_raw = request.args.get("limit")
    if limit_raw is None:
        limit = 100
    else:
        try:
            limit = int(limit_raw)
            if not 1 <= limit <= 1000:
                return jsonify({"error": "limit must be an integer between 1 and 1000"}), 400
        except (ValueError, TypeError):
            return jsonify({"error": "limit must be an integer between 1 and 1000"}), 400
    source = request.args.get("source")
    if source is not None and source not in VALID_SOURCES:
        return jsonify({"error": f"source must be one of {sorted(VALID_SOURCES)}"}), 400
    return jsonify(get_events(limit=limit, source=source))


@app.route("/api/alerts")
def alerts():
    """Return recent rule alerts for frontend feeds.

    Query parameters:
        limit: integer from 1 to 1000, default 100
        severity: Low, Medium, High, or Critical
        rule_id: rule identifier such as R001
        source: normalized event source
        incident_id: correlated incident identifier
    """
    limit_raw = request.args.get("limit")
    try:
        limit = 100 if limit_raw is None else int(limit_raw)
        if not 1 <= limit <= 1000:
            raise ValueError
    except (ValueError, TypeError):
        return jsonify({"error": "limit must be an integer between 1 and 1000"}), 400

    severity = request.args.get("severity")
    if severity is not None and severity not in {"Low", "Medium", "High", "Critical"}:
        return jsonify({"error": "severity must be Low, Medium, High, or Critical"}), 400

    source = request.args.get("source")
    if source is not None and source not in VALID_SOURCES:
        return jsonify({"error": f"source must be one of {sorted(VALID_SOURCES)}"}), 400

    return jsonify(
        get_alerts(
            limit=limit,
            severity=severity,
            rule_id=request.args.get("rule_id"),
            source=source,
            incident_id=request.args.get("incident_id"),
        )
    )


@app.route("/api/incidents")
def incidents():
    """Return correlated incidents for timeline and investigation views."""
    limit_raw = request.args.get("limit")
    try:
        limit = 100 if limit_raw is None else int(limit_raw)
        if not 1 <= limit <= 1000:
            raise ValueError
    except (ValueError, TypeError):
        return jsonify({"error": "limit must be an integer between 1 and 1000"}), 400
    status = request.args.get("status")
    if status is not None and status != "open":
        return jsonify({"error": "status must be open"}), 400
    return jsonify(get_incidents(limit=limit, status=status))


@app.route("/api/synthetic/summary", methods=["POST"])
def synthetic_summary():
    """Create a template-based narrative from explicitly synthetic-live events."""
    if APP_PORT != 5000:
        return jsonify({"error": "Synthetic summaries are available only on the synthetic dashboard"}), 404

    db = _get_db()
    events = list(
        db["events"]
        .find({"raw": {"$regex": "^SYNTHETIC LIVE:"}})
        .sort("_id", -1)
        .limit(50)
    )
    if not events:
        return jsonify({"error": "No SYNTHETIC LIVE events are available to summarize"}), 404

    event_ids = [event["event_id"] for event in events if event.get("event_id")]
    alerts = list(
        db["alerts"]
        .find({"event.event_id": {"$in": event_ids}})
        .sort("created_at", -1)
        .limit(50)
    )
    try:
        model, summary = generate_synthetic_summary(events, alerts)
    except (RuntimeError, ValueError) as exc:
        return jsonify({"error": str(exc)}), 503

    return jsonify(
        {
            "model": model,
            "summary": summary,
            "disclaimer": "Fabricated template-based demo narrative from synthetic examples only; not AI analysis or a security verdict.",
            "events_summarized": len(events),
            "alerts_summarized": len(alerts),
        }
    )


if __name__ == "__main__":
    # Debug mode is opt-in and must never be enabled by default.
    debug = os.environ.get("APP_ENV") == "local"
    app.run(host="127.0.0.1", debug=debug, port=APP_PORT)
