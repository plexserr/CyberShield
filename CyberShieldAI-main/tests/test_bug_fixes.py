from types import SimpleNamespace
from uuid import uuid4

import pytest

from backend import schema
from backend.collectors import network_monitor, process_monitor
from backend.ingest.url_analyzer import analyze_url
from backend.rules.mongo_reader import MongoEventStream
from backend import detection_runner
from backend.correlation import correlation_key
from backend.demo_data import make_demo_events


def _process_info(pid, create_time, name="test.exe"):
    return SimpleNamespace(
        info={
            "pid": pid,
            "name": name,
            "username": "user",
            "ppid": 1,
            "exe": f"C:\\{name}",
            "cmdline": [name],
            "create_time": create_time,
        }
    )


def test_process_pid_reuse_emits_end_and_start(monkeypatch):
    snapshots = iter([
        [_process_info(7, 100.0, "old.exe")],
        [_process_info(7, 200.0, "new.exe")],
    ])
    monkeypatch.setattr(process_monitor.psutil, "process_iter", lambda fields: next(snapshots))

    first_events, previous = process_monitor.poll({})
    second_events, _ = process_monitor.poll(previous)

    assert [event["type"] for event in first_events] == ["process_start"]
    assert {event["type"] for event in second_events} == {"process_start", "process_end"}
    assert {event["details"]["name"] for event in second_events} == {"old.exe", "new.exe"}


def test_network_status_change_is_not_a_new_connection():
    address = SimpleNamespace(ip="10.0.0.1", port=50000)
    remote = SimpleNamespace(ip="8.8.8.8", port=443)
    first = SimpleNamespace(pid=123, laddr=address, raddr=remote, status="SYN_SENT")
    second = SimpleNamespace(pid=123, laddr=address, raddr=remote, status="ESTABLISHED")

    previous = network_monitor._snapshot
    try:
        network_monitor._snapshot = lambda: {network_monitor._connection_key(first): {"status": first.status, "remote_addr": "8.8.8.8:443"}}
        _, previous_snapshot = network_monitor.poll({})
        network_monitor._snapshot = lambda: {network_monitor._connection_key(second): {"status": second.status, "remote_addr": "8.8.8.8:443"}}
        events, _ = network_monitor.poll(previous_snapshot)
    finally:
        network_monitor._snapshot = previous

    assert events == []


def test_validate_event_rejects_invalid_identity_and_type():
    event = schema.make_event("process", "process_start", {"pid": 1})

    invalid_id = dict(event, event_id="not-a-uuid")
    assert schema.validate_event(invalid_id) == (False, "event_id must be a valid UUID")

    invalid_type = dict(event, type="connection")
    assert schema.validate_event(invalid_type) == (
        False,
        "invalid type 'connection' for source 'process'",
    )


@pytest.mark.parametrize("value", ["", "not a url", "ftp://example.com", "http://"])
def test_analyze_url_rejects_invalid_urls(value):
    with pytest.raises(ValueError):
        analyze_url(value)


def test_corrupt_watermark_is_reported(tmp_path):
    watermark = tmp_path / "watermark"
    watermark.write_text("not-an-object-id", encoding="utf-8")

    with pytest.raises(RuntimeError, match="Invalid Mongo event watermark"):
        MongoEventStream(watermark)._read_watermark()


def test_detection_runner_acknowledges_only_after_alert_writes(monkeypatch):
    class FakeStream:
        def __init__(self):
            self.acknowledged = None

        def read_new(self):
            return [{"event_id": "event-1", "source": "process"}], "watermark-1"

        def acknowledge(self, watermark):
            self.acknowledged = watermark

    class FakeEngine:
        def evaluate(self, event):
            return [{"event": event, "rule_id": "R001"}]

    stream = FakeStream()
    inserted = []
    monkeypatch.setattr(detection_runner, "insert_alert", lambda alert: inserted.append(alert) or True)

    result = detection_runner.process_once(stream, FakeEngine())

    assert result == (1, 1)
    assert len(inserted) == 1
    assert stream.acknowledged == "watermark-1"


def test_detection_runner_does_not_acknowledge_when_alert_write_fails(monkeypatch):
    class FakeStream:
        def __init__(self):
            self.acknowledged = False

        def read_new(self):
            return [{"event_id": "event-1", "source": "process"}], "watermark-1"

        def acknowledge(self, watermark):
            self.acknowledged = True

    class FakeEngine:
        def evaluate(self, event):
            return [{"event": event, "rule_id": "R001"}]

    def fail_insert(alert):
        raise RuntimeError("database unavailable")

    stream = FakeStream()
    monkeypatch.setattr(detection_runner, "insert_alert", fail_insert)

    with pytest.raises(RuntimeError, match="database unavailable"):
        detection_runner.process_once(stream, FakeEngine())

    assert stream.acknowledged is False


def test_correlation_key_groups_process_alerts_by_host_and_pid():
    alert = {
        "event": {
            "host": "HOST01",
            "source": "process",
            "details": {"pid": 1234},
        }
    }

    assert correlation_key(alert) == "HOST01:pid:1234"


def test_correlation_key_uses_source_when_pid_is_missing():
    alert = {
        "event": {
            "host": "HOST01",
            "source": "upload_url",
            "details": {},
        }
    }

    assert correlation_key(alert) == "HOST01:source:upload_url"


def test_demo_events_are_schema_valid_and_marked_synthetic():
    events = make_demo_events()
    assert len(events) >= 8
    assert len({event["event_id"] for event in events}) == len(events)

    for event in events:
        valid, reason = schema.validate_event(event)
        assert valid, reason
        assert event["host"] == "DEMO-HOST"
        assert event["raw"].startswith("SYNTHETIC DEMO:")
