"""Template-based summaries for the synthetic dashboard demo."""

from __future__ import annotations


def generate_synthetic_summary(
    events: list[dict],
    alerts: list[dict],
) -> tuple[str, str]:
    """Build a clearly labeled demo narrative from synthetic records only."""
    if not events:
        raise ValueError("No synthetic live events are available to summarize")

    classifications = [
        event.get("details", {}).get("demo_classification")
        for event in events
    ]
    suspicious_count = classifications.count("suspicious")
    safe_count = classifications.count("safe")
    other_count = len(events) - suspicious_count - safe_count

    severities = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    highest_alert = max(
        alerts,
        key=lambda alert: severities.get(alert.get("severity"), 0),
        default=None,
    )
    matched_events = {
        alert.get("event", {}).get("event_id")
        for alert in alerts
        if alert.get("event", {}).get("event_id")
    }
    no_match_count = sum(
        1 for event in events
        if event.get("event_id") not in matched_events
    )

    summary = (
        f"This synthetic demo batch contains {len(events)} simulated event(s): "
        f"{suspicious_count} labeled suspicious and {safe_count} labeled safe"
    )
    if other_count:
        summary += f", with {other_count} lacking a demo classification"
    summary += "."

    if highest_alert:
        rule = highest_alert.get("rule_id") or "a configured rule"
        severity = highest_alert.get("severity") or "unspecified severity"
        summary += (
            f" {len(alerts)} configured rule alert(s) were associated with the batch; "
            f"the highest recorded was {rule} at {severity}."
        )
    else:
        summary += " No configured rule alerts were recorded for this batch."

    summary += (
        f" {no_match_count} event(s) had no associated alert. "
        "These are fabricated demo records and heuristic labels, not observations "
        "from a real computer or a security verdict."
    )
    return "Demo template", summary
