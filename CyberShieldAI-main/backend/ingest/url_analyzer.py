"""
ingest/url_analyzer.py
-------------------------
Heuristic-only URL risk checks for the MVP (no external API calls, so
this never breaks the demo). VirusTotal / reputation API integration
is a stretch goal layered on top later — see analyze_url()'s docstring.

Usage (standalone sanity check):
    python -m ingest.url_analyzer
"""

import ipaddress
import re
import sys
from urllib.parse import urlparse

try:
    from ..schema import make_event
except ImportError:
    sys.path.append("..")
    from schema import make_event

# Small starter list — expand as needed. Not exhaustive; heuristic only.
SUSPICIOUS_TLDS = {
    ".zip", ".mov", ".xyz", ".top", ".click", ".gq", ".tk", ".ml", ".cf",
}

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
}


def _is_ip_literal(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except (ValueError, TypeError):
        return False


def analyze_url(url):
    """
    Run heuristic checks on a URL and return a risk assessment dict.

    Stretch goal (not implemented here, add later if time allows):
    call a free-tier reputation API (e.g. VirusTotal) and merge its
    verdict into `reasons` / bump `risk_score`. Keep this heuristic
    path as the always-on fallback so the demo never depends on an
    external API being up.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")

    url = url.strip()
    parsed = urlparse(url if "://" in url else f"http://{url}")
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or any(char.isspace() for char in parsed.hostname)
    ):
        raise ValueError("URL must contain a valid HTTP or HTTPS hostname")

    reasons = []
    risk_score = 0

    hostname = parsed.hostname or ""

    if _is_ip_literal(hostname):
        reasons.append("Host is a raw IP address, not a domain name")
        risk_score += 30

    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            reasons.append(f"Uses uncommon/high-abuse TLD '{tld}'")
            risk_score += 20
            break

    if hostname in KNOWN_SHORTENERS:
        reasons.append(f"Known URL shortener ({hostname}) — destination is hidden")
        risk_score += 15

    subdomain_depth = hostname.count(".")
    if subdomain_depth >= 4:
        reasons.append(f"Unusually deep subdomain nesting ({subdomain_depth} levels)")
        risk_score += 15

    if re.search(r"(login|verify|secure|account|update).{0,15}(bank|paypal|apple|microsoft)", url, re.I):
        reasons.append("URL text mimics a login/verification page for a known brand")
        risk_score += 25

    if "@" in url:
        reasons.append("Contains '@' — can be used to obscure the real destination host")
        risk_score += 25

    risk_score = min(risk_score, 100)
    severity = (
        "Critical" if risk_score >= 70 else
        "High" if risk_score >= 45 else
        "Medium" if risk_score >= 20 else
        "Low"
    )

    return {
        "url": url,
        "hostname": hostname,
        "risk_score": risk_score,
        "severity": severity,
        "reasons": reasons,
    }


def make_url_event(url):
    """Analyze a URL and wrap the result in a normalized schema event."""
    result = analyze_url(url)
    return make_event(
        source="upload_url",
        type_="url_check",
        details=result,
        raw=url,
    )


if __name__ == "__main__":
    test_urls = [
        "http://192.168.1.5/login-secure-update-paypal",
        "https://bit.ly/3xample",
        "https://accounts.google.com/signin",
        "http://a.b.c.d.e.free-gift.tk",
    ]
    for u in test_urls:
        ev = make_url_event(u)
        print(f"{ev['details']['severity']:<8} score={ev['details']['risk_score']:<4} "
              f"{u}  -> {ev['details']['reasons']}")