import importlib
import re

import pytest


@pytest.fixture
def api(monkeypatch):
    from backend import models

    monkeypatch.setattr(models, "init_db", lambda: None)
    monkeypatch.setenv("DEMO_USERNAME", "admin")
    monkeypatch.setenv("DEMO_PASSWORD", "1234")
    monkeypatch.setenv("FLASK_SECRET_KEY", "test-session-secret")
    return importlib.import_module("backend.app")


@pytest.fixture
def client(api):
    test_client = api.app.test_client()
    login_page = test_client.get("/login")
    csrf_token = re.search(
        rb'name="csrf_token" value="([^"]+)"',
        login_page.data,
    ).group(1).decode()
    response = test_client.post(
        "/login",
        data={"username": "admin", "password": "1234", "csrf_token": csrf_token},
    )
    assert response.status_code == 302
    return test_client


def _csrf_headers(client):
    with client.session_transaction() as session:
        return {"X-CSRF-Token": session["csrf_token"]}


def test_unauthenticated_dashboard_redirects_and_apis_reject_access(api):
    unauthenticated = api.app.test_client()

    dashboard = unauthenticated.get("/")
    events = unauthenticated.get("/api/events")
    upload = unauthenticated.post("/upload/url", json={"url": "https://example.com"})

    assert dashboard.status_code == 302
    assert dashboard.headers["Location"].startswith("/login")
    assert events.status_code == 401
    assert events.get_json() == {"error": "Authentication required"}
    assert upload.status_code == 401


def test_favicon_does_not_redirect_or_replace_login_csrf_cookie(api):
    client = api.app.test_client()
    login_page = client.get("/login")
    token = re.search(
        rb'name="csrf_token" value="([^"]+)"',
        login_page.data,
    ).group(1).decode()
    cookie_name = "cybershield_login_csrf_5000"
    cookie_before = client.get_cookie(cookie_name)

    favicon = client.get("/favicon.ico")

    assert favicon.status_code == 204
    assert client.get_cookie(cookie_name).value == cookie_before.value
    retry = client.post(
        "/login",
        data={"username": "admin", "password": "1234", "csrf_token": token},
    )
    assert retry.status_code == 302


def test_login_requires_credentials_and_sets_http_only_session_cookie(api):
    unauthenticated = api.app.test_client()
    login_page = unauthenticated.get("/login")
    assert login_page.status_code == 200
    csrf_token = re.search(
        rb'name="csrf_token" value="([^"]+)"',
        login_page.data,
    ).group(1).decode()

    rejected = unauthenticated.post(
        "/login",
        data={"username": "admin", "password": "wrong", "csrf_token": csrf_token},
    )
    assert rejected.status_code == 401

    refreshed_page = unauthenticated.get("/login")
    csrf_token = re.search(
        rb'name="csrf_token" value="([^"]+)"',
        refreshed_page.data,
    ).group(1).decode()
    accepted = unauthenticated.post(
        "/login",
        data={"username": "admin", "password": "1234", "csrf_token": csrf_token},
    )
    cookie = accepted.headers["Set-Cookie"]

    assert accepted.status_code == 302
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_login_rejects_missing_csrf_token(api):
    response = api.app.test_client().post(
        "/login",
        data={"username": "admin", "password": "1234"},
    )

    assert response.status_code == 403


def test_expired_login_form_returns_a_working_fresh_token(api):
    client = api.app.test_client()
    client.get("/login")
    response = client.post(
        "/login",
        data={"username": "admin", "password": "1234", "csrf_token": "expired-token"},
    )
    assert response.status_code == 403
    refreshed_token = re.search(
        rb'name="csrf_token" value="([^"]+)"',
        response.data,
    ).group(1).decode()

    retry = client.post(
        "/login",
        data={"username": "admin", "password": "1234", "csrf_token": refreshed_token},
    )

    assert retry.status_code == 302


def test_authenticated_state_changes_require_csrf(client):
    response = client.post("/upload/url", json={"url": "https://example.com"})

    assert response.status_code == 403
    assert response.get_json() == {"error": "Invalid or missing CSRF token"}


def test_logout_clears_session_and_protects_dashboard(client):
    response = client.post("/logout", headers=_csrf_headers(client))
    dashboard = client.get("/")

    assert response.status_code == 302
    assert dashboard.status_code == 302
    assert dashboard.headers["Location"].startswith("/login")


def test_login_rejects_external_redirect_target(api):
    unauthenticated = api.app.test_client()
    login_page = unauthenticated.get("/login?next=https://example.com")
    csrf_token = re.search(
        rb'name="csrf_token" value="([^"]+)"',
        login_page.data,
    ).group(1).decode()

    response = unauthenticated.post(
        "/login",
        data={
            "username": "admin",
            "password": "1234",
            "csrf_token": csrf_token,
            "next": "https://example.com",
        },
    )

    assert response.status_code == 302
    assert response.headers["Location"] == "/"


@pytest.mark.parametrize(
    "path,params",
    [
        ("/api/events", {"source": "not-a-source"}),
        ("/api/alerts", {"source": "not-a-source"}),
        ("/api/alerts", {"severity": "urgent"}),
        ("/api/incidents", {"status": "closed"}),
    ],
)
def test_invalid_api_filters_return_400(client, path, params):
    response = client.get(path, query_string=params)

    assert response.status_code == 400
    assert "error" in response.get_json()


def test_root_serves_local_dashboard(client):
    response = client.get("/")

    assert response.status_code == 200
    assert b"Synthetic live simulation" in response.data
    assert b"SYNTHETIC LIVE:" in response.data
    assert b"No processes are run" in response.data
    assert b"/api/alerts" in response.data
    assert b"Suspicious" in response.data
    assert b"No rule match" in response.data
    assert b"no match does not mean safe" in response.data
    assert b"127.0.0.1" in response.data
    assert b"http://127.0.0.1:5001/live" in response.data


def test_live_route_redirects_to_separate_live_instance(client, api, monkeypatch):
    monkeypatch.setattr(api, "APP_PORT", 5000)
    response = client.get("/live")

    assert response.status_code == 302
    assert response.headers["Location"] == "http://127.0.0.1:5001/live"


def test_live_route_serves_dashboard_on_live_instance(client, api, monkeypatch):
    monkeypatch.setattr(api, "APP_PORT", 5001)
    response = client.get("/live")

    assert response.status_code == 200
    assert b'id="ai-summary-title"' not in response.data
    assert b"Live telemetry" in response.data
    assert b"Open synthetic fallback" in response.data
    assert b"Collection may be incomplete" in response.data
    assert b"No live alerts yet. Severity is shown when a detection rule fires." in response.data
    assert b"No live incidents yet. Incidents appear when alerts are correlated." in response.data
    assert b"http://127.0.0.1:5000/" in response.data


def test_live_instance_root_redirects_to_live_view(client, api, monkeypatch):
    monkeypatch.setattr(api, "APP_PORT", 5001)
    response = client.get("/")

    assert response.status_code == 302
    assert response.headers["Location"] == "/live"


def test_synthetic_summary_uses_only_synthetic_live_records(client, api, monkeypatch):
    event = {
        "event_id": "synthetic-event",
        "raw": "SYNTHETIC LIVE: test",
        "source": "process",
        "type": "process_start",
        "timestamp": "2026-01-01T00:00:00+00:00",
        "details": {"demo_entity": "sample", "demo_classification": "suspicious"},
    }

    class FakeCursor:
        def sort(self, *args):
            return self

        def limit(self, *args):
            return self

        def __iter__(self):
            return iter([event])

    class FakeCollection:
        def __init__(self, documents):
            self.documents = documents
            self.query = None

        def find(self, query):
            self.query = query
            return FakeCursorFor(self.documents)

    class FakeCursorFor(FakeCursor):
        def __init__(self, documents):
            self.documents = documents

        def __iter__(self):
            return iter(self.documents)

    events_collection = FakeCollection([event])
    alerts_collection = FakeCollection(
        [{"event": {"event_id": "synthetic-event"}, "rule_id": "R001", "severity": "Critical"}]
    )

    class FakeDB:
        def __getitem__(self, name):
            return {"events": events_collection, "alerts": alerts_collection}[name]

    monkeypatch.setattr(api, "APP_PORT", 5000)
    monkeypatch.setattr(api, "_get_db", lambda: FakeDB())
    summarized = {}

    def fake_summary(events, alerts):
        summarized["events"] = events
        summarized["alerts"] = alerts
        return "llama3.2:3b", "Only synthetic activity was summarized."

    monkeypatch.setattr(api, "generate_synthetic_summary", fake_summary)
    response = client.post("/api/synthetic/summary", headers=_csrf_headers(client))

    assert response.status_code == 200
    assert events_collection.query == {"raw": {"$regex": "^SYNTHETIC LIVE:"}}
    assert alerts_collection.query == {"event.event_id": {"$in": ["synthetic-event"]}}
    assert summarized["events"] == [event]
    assert response.get_json()["summary"] == "Only synthetic activity was summarized."
    assert "not AI analysis" in response.get_json()["disclaimer"]


def test_synthetic_summary_is_not_available_on_live_dashboard(client, api, monkeypatch):
    monkeypatch.setattr(api, "APP_PORT", 5001)
    response = client.post("/api/synthetic/summary", headers=_csrf_headers(client))

    assert response.status_code == 404


def test_health_endpoint_returns_json(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_alert_filters_are_passed_to_storage(client, monkeypatch):
    from backend import app as app_module

    calls = {}

    def fake_get_alerts(**filters):
        calls.update(filters)
        return []

    monkeypatch.setattr(app_module, "get_alerts", fake_get_alerts)
    response = client.get(
        "/api/alerts",
        query_string={"source": "process", "severity": "High", "limit": 25},
    )

    assert response.status_code == 200
    assert calls == {
        "limit": 25,
        "severity": "High",
        "rule_id": None,
        "source": "process",
        "incident_id": None,
    }


@pytest.mark.parametrize(
    "body",
    [
        [],
        "https://example.com",
        {"url": 123},
        {"url": ""},
        {"url": "not a url"},
        {"url": "ftp://example.com"},
    ],
)
def test_invalid_url_upload_returns_400_without_persisting(client, monkeypatch, body):
    from backend import ingest_routes

    persisted = []
    monkeypatch.setattr(ingest_routes, "insert_event", persisted.append)

    response = client.post("/upload/url", json=body, headers=_csrf_headers(client))

    assert response.status_code == 400
    assert "error" in response.get_json()
    assert persisted == []


def test_url_persistence_failure_returns_generic_500(client, monkeypatch):
    from backend import ingest_routes

    def fail_insert(event):
        raise RuntimeError("database details")

    monkeypatch.setattr(ingest_routes, "insert_event", fail_insert)

    response = client.post(
        "/upload/url",
        json={"url": "https://example.com"},
        headers=_csrf_headers(client),
    )

    assert response.status_code == 500
    assert response.get_json() == {"error": "Failed to process URL"}
