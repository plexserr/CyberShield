import os

import pytest

from backend.server import configure_environment


def test_server_configures_isolated_synthetic_demo_defaults(monkeypatch):
    for key in ("CYBERSHIELD_SYNTHETIC_DB", "MONGO_DB", "APP_PORT", "DEMO_USERNAME", "DEMO_PASSWORD"):
        monkeypatch.delenv(key, raising=False)

    configure_environment()

    assert os.environ["MONGO_DB"] == "cybershield_synthetic_live"
    assert os.environ["APP_PORT"] == "5000"
    assert os.environ["DEMO_USERNAME"] == "admin"
    assert os.environ["DEMO_PASSWORD"] == "1234"


def test_server_respects_custom_demo_credentials_and_db(monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_SYNTHETIC_DB", "my_synthetic_demo")
    monkeypatch.setenv("DEMO_USERNAME", "demo-user")
    monkeypatch.setenv("DEMO_PASSWORD", "local-secret")

    configure_environment()

    assert os.environ["MONGO_DB"] == "my_synthetic_demo"
    assert os.environ["DEMO_USERNAME"] == "demo-user"
    assert os.environ["DEMO_PASSWORD"] == "local-secret"


def test_server_rejects_live_database_for_synthetic_demo(monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_SYNTHETIC_DB", "cybershield_live_demo")

    with pytest.raises(ValueError, match="must not be the live telemetry database"):
        configure_environment()
