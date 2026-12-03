from backend.rules.engine import RuleEngine
from backend.schema import validate_event
from backend.synthetic_live_runner import make_synthetic_live_events


def test_synthetic_live_batch_mixes_rule_matches_with_benign_events():
    events = make_synthetic_live_events(3)
    engine = RuleEngine("backend/rules/rules.yaml")
    by_entity = {event["details"]["demo_entity"]: event for event in events}
    rule_ids = {
        entity: [alert["rule_id"] for alert in engine.evaluate(event)]
        for entity, event in by_entity.items()
    }

    assert set(by_entity) == {
        "benign-powershell",
        "benign-web-connection",
        "simulated-office-child-process",
        "simulated-suspicious-connection",
    }
    assert rule_ids["benign-powershell"] == []
    assert rule_ids["benign-web-connection"] == []
    assert rule_ids["simulated-office-child-process"] == ["R001"]
    assert rule_ids["simulated-suspicious-connection"] == ["R015"]
    assert all(validate_event(event)[0] for event in events)


def test_synthetic_live_events_are_marked_and_do_not_execute_commands():
    first_cycle = make_synthetic_live_events(1)
    second_cycle = make_synthetic_live_events(2)

    assert all(event["raw"].startswith("SYNTHETIC LIVE:") for event in first_cycle)
    assert all(event["host"] == "SYNTHETIC-LIVE-HOST" for event in first_cycle)
    assert first_cycle[2]["details"]["demo_classification"] == "suspicious"
    assert "nothing was executed" in first_cycle[2]["raw"]
    assert "no connection was made" in first_cycle[3]["raw"]
    assert first_cycle[2]["details"]["pid"] != second_cycle[2]["details"]["pid"]
