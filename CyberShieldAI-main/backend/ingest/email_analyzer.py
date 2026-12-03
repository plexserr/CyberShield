"""
ingest/email_analyzer.py
---------------------------
Parses an uploaded .eml file's headers and flags common phishing
indicators: missing/failed SPF-DKIM-DMARC, From/Reply-To domain
mismatch, suspicious display-name spoofing.

Uses Python's built-in `email` module — no extra dependency needed.

Usage (standalone sanity check):
    python -m ingest.email_analyzer sample_data/sample_email.eml
"""

import re
import sys
from email import policy
from email.parser import BytesParser

try:
    from ..schema import make_event
except ImportError:
    sys.path.append("..")
    from schema import make_event


def _domain_of(address):
    if not address or "@" not in address:
        return None
    return address.split("@")[-1].strip(">").lower()


def analyze_email_headers(filepath):
    """
    Parse a .eml file and return a dict of extracted headers plus a
    heuristic phishing risk assessment.
    """
    with open(filepath, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    from_addr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    auth_results = msg.get("Authentication-Results", "") or ""
    subject = msg.get("Subject", "")

    reasons = []
    risk_score = 0

    # SPF / DKIM / DMARC presence check (looks inside Authentication-Results)
    for mechanism in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{mechanism}=(\w+)", auth_results, re.I)
        if not m:
            reasons.append(f"No {mechanism.upper()} result found in headers")
            risk_score += 10
        elif m.group(1).lower() not in ("pass",):
            reasons.append(f"{mechanism.upper()} check did not pass ({m.group(1)})")
            risk_score += 20

    from_domain = _domain_of(from_addr)
    reply_domain = _domain_of(reply_to)
    return_domain = _domain_of(return_path)

    if reply_domain and from_domain and reply_domain != from_domain:
        reasons.append(f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})")
        risk_score += 25

    if return_domain and from_domain and return_domain != from_domain:
        reasons.append(f"Return-Path domain ({return_domain}) differs from From domain ({from_domain})")
        risk_score += 15

    # Display-name spoofing: "PayPal Support <weird123@random-domain.ru>"
    display_match = re.match(r'^"?([^"<]+)"?\s*<(.+)>$', from_addr.strip())
    if display_match:
        display_name = display_match.group(1).strip()
        if re.search(r"paypal|apple|microsoft|bank|amazon", display_name, re.I) and from_domain:
            known_brand = re.search(r"paypal|apple|microsoft|bank|amazon", display_name, re.I).group(0).lower()
            if known_brand not in from_domain:
                reasons.append(f"Display name mentions '{known_brand}' but sending domain is '{from_domain}'")
                risk_score += 30

    risk_score = min(risk_score, 100)
    severity = (
        "Critical" if risk_score >= 70 else
        "High" if risk_score >= 45 else
        "Medium" if risk_score >= 20 else
        "Low"
    )

    return {
        "subject": subject,
        "from": from_addr,
        "reply_to": reply_to,
        "return_path": return_path,
        "from_domain": from_domain,
        "reply_domain": reply_domain,
        "risk_score": risk_score,
        "severity": severity,
        "reasons": reasons,
    }


def make_email_event(filepath):
    """Analyze an .eml file and wrap the result in a normalized schema event."""
    result = analyze_email_headers(filepath)
    # Read bounded original content for the raw field instead of filepath
    try:
        with open(filepath, "rb") as f:
            raw_content = f.read(4096).decode("utf-8", errors="replace")  # First 4KB
    except Exception:
        raw_content = None
    return make_event(
        source="upload_email",
        type_="email_header",
        details=result,
        raw=raw_content,
    )


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "sample_data/sample_email.eml"
    ev = make_email_event(path)
    print(f"Severity: {ev['details']['severity']}  Score: {ev['details']['risk_score']}")
    for r in ev["details"]["reasons"]:
        print(" -", r)