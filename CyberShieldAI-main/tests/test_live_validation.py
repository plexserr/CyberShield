from backend.live_validation import compare_detection
from backend.rules.engine import RuleEngine
from backend.schema import make_event


def test_live_audit_matches_expected_alerts_and_ignores_benign_events():
    engine = RuleEngine("backend/rules/rules.yaml")
    suspicious = make_event(
        "process",
        "process_start",
        {"name": "powershell.exe", "parent_name": "winword.exe"},
        host="LIVE-TEST",
    )
    benign = make_event(
        "network",
        "connection",
        {"remote_addr": "198.51.100.25:443", "process_name": "browser.exe"},
        host="LIVE-TEST",
    )
    stored_alerts = [
        {
            "event": {"event_id": suspicious["event_id"]},
            "rule_id": "R001",
        }
    ]

    report = compare_detection([suspicious, benign], stored_alerts, engine)

    assert report["events_scanned"] == 2
    assert report["events_by_source"] == {"network": 1, "process": 1}
    assert report["rule_matches_expected"] == 1
    assert report["missing_alert_count"] == 0
    assert report["stored_alerts_without_current_rule_match"] == 0
    assert report["status"] == "pass"


def test_live_audit_reports_rule_matches_missing_from_persistence():
    engine = RuleEngine("backend/rules/rules.yaml")
    event = make_event(
        "network",
        "connection",
        {"remote_addr": "192.0.2.44:4444", "process_name": "demo.exe"},
        host="LIVE-TEST",
    )

    report = compare_detection([event], [], engine)

    assert report["rule_matches_expected"] == 1
    assert report["missing_alert_count"] == 1
    assert report["missing_alerts_by_rule"] == {"R015": 1}
    assert report["status"] == "attention"


def test_live_audit_flags_stored_alerts_not_matched_by_current_rules():
    engine = RuleEngine("backend/rules/rules.yaml")
    event = make_event(
        "network",
        "connection",
        {"remote_addr": "198.51.100.25:443"},
        host="LIVE-TEST",
    )
    stored_alerts = [{"event": {"event_id": event["event_id"]}, "rule_id": "R999"}]

    report = compare_detection([event], stored_alerts, engine)

    assert report["missing_alert_count"] == 0
    assert report["stored_alerts_without_current_rule_match"] == 1
    assert report["status"] == "attention"


def test_live_audit_does_not_call_zero_matches_a_pass():
    engine = RuleEngine("backend/rules/rules.yaml")
    event = make_event(
        "network",
        "connection",
        {"remote_addr": "198.51.100.25:443"},
        host="LIVE-TEST",
    )

    report = compare_detection([event], [], engine)

    assert report["rule_matches_expected"] == 0
    assert report["status"] == "no_rule_matches"
