import pytest

from backend.ai_summary import generate_synthetic_summary


def test_summary_generates_clear_demo_narrative_from_synthetic_counts():
    events = [
        {
            "event_id": "suspicious",
            "details": {"demo_classification": "suspicious"},
        },
        {"event_id": "safe", "details": {"demo_classification": "safe"}},
        {"event_id": "other", "details": {}},
    ]
    alerts = [
        {
            "event": {"event_id": "suspicious"},
            "rule_id": "R001",
            "severity": "Critical",
        }
    ]

    label, summary = generate_synthetic_summary(events, alerts)

    assert label == "Demo template"
    assert "3 simulated event(s)" in summary
    assert "1 labeled suspicious and 1 labeled safe" in summary
    assert "1 lacking a demo classification" in summary
    assert "R001 at Critical" in summary
    assert "2 event(s) had no associated alert" in summary
    assert "not observations from a real computer" in summary


def test_summary_explains_when_there_are_no_rule_alerts():
    label, summary = generate_synthetic_summary(
        [{"event_id": "safe", "details": {"demo_classification": "safe"}}],
        [],
    )

    assert label == "Demo template"
    assert "No configured rule alerts were recorded" in summary
    assert "1 event(s) had no associated alert" in summary


def test_summary_requires_at_least_one_event():
    with pytest.raises(ValueError, match="No synthetic live events"):
        generate_synthetic_summary([], [])
