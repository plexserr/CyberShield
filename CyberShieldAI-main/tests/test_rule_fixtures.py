from collections import Counter
from pathlib import Path

import yaml

from backend.ingest.email_analyzer import make_email_event
from backend.ingest.log_parser import parse_log_file
from backend.rules.engine import RuleEngine
from backend.schema import validate_event

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"
ENGINE = RuleEngine(ROOT / "backend" / "rules" / "rules.yaml")


def _rule_ids(event):
    return sorted(alert["rule_id"] for alert in ENGINE.evaluate(event))


def test_behavior_fixtures_separate_suspicious_from_common_benign_lolbin_use():
    cases = yaml.safe_load((FIXTURES / "rule_cases.yaml").read_text(encoding="utf-8"))["cases"]

    for case in cases:
        assert _rule_ids(case["event"]) == case["expected"], case["name"]


def test_behavior_fixtures_cover_every_detection_rule():
    cases = yaml.safe_load((FIXTURES / "rule_cases.yaml").read_text(encoding="utf-8"))["cases"]
    rules = yaml.safe_load((ROOT / "backend" / "rules" / "rules.yaml").read_text(encoding="utf-8"))["rules"]
    covered_rule_ids = {rule_id for case in cases for rule_id in case["expected"]}

    assert covered_rule_ids == {rule["id"] for rule in rules}


def test_rules_without_sufficient_behavioral_context_have_no_mitre_mapping():
    cases = yaml.safe_load((FIXTURES / "rule_cases.yaml").read_text(encoding="utf-8"))["cases"]
    unmapped_rule_ids = {"R002", "R003", "R012", "R015", "R016", "R020"}

    for case in cases:
        alerts = ENGINE.evaluate(case["event"])
        for alert in alerts:
            if alert["rule_id"] in unmapped_rule_ids:
                assert alert["mitre"] is None, case["name"]


def test_suspicious_sample_log_produces_expected_upload_alerts():
    events = parse_log_file(str(ROOT / "data" / "sample_data" / "sample_log.txt"))
    observed = Counter(rule_id for event in events for rule_id in _rule_ids(event))

    assert observed == Counter({"R016": 3, "R017": 1, "R018": 1})
    assert all(validate_event(event)[0] for event in events)


def test_benign_syslog_fixture_does_not_trigger_upload_log_rules():
    events = parse_log_file(str(FIXTURES / "benign_syslog.log"))

    assert events
    assert all(_rule_ids(event) == [] for event in events)
    assert all(validate_event(event)[0] for event in events)


def test_suspicious_email_fixture_triggers_email_rules():
    event = make_email_event(str(ROOT / "data" / "sample_data" / "sample_email.eml"))

    assert _rule_ids(event) == ["R019", "R020"]
    assert validate_event(event)[0]


def test_benign_email_fixture_does_not_trigger_email_rules():
    event = make_email_event(str(FIXTURES / "benign_email.eml"))

    assert event["details"]["severity"] == "Low"
    assert _rule_ids(event) == []
    assert validate_event(event)[0]
