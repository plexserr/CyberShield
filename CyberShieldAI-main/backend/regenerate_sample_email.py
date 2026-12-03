"""
regenerate_sample_email.py
-----------------------------
Run this once to (re)create data/sample_data/sample_email.eml with
known-good content. Avoids all PowerShell quoting issues by writing
the content as a plain Python file instead of a one-line -c command.

Usage:
    python regenerate_sample_email.py
"""

import os

CONTENT = (
    'From: "PayPal Support" <security@paypa1-verify.ru>\n'
    'Reply-To: billing@totally-legit-refunds.ru\n'
    'Return-Path: <bounce@totally-legit-refunds.ru>\n'
    'Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=totally-legit-refunds.ru; dkim=none; dmarc=fail\n'
    'Subject: Urgent: Your account has been limited\n'
    'To: victim@example.com\n'
    'Content-Type: text/plain; charset="utf-8"\n'
    '\n'
    'Dear Customer,\n'
    '\n'
    'We noticed unusual activity on your account. Please verify your details\n'
    'immediately by clicking the link below or your account will be suspended\n'
    'within 24 hours.\n'
    '\n'
    'http://192.168.1.5/login-secure-update-paypal\n'
    '\n'
    'Thank you,\n'
    'PayPal Security Team\n'
)

OUTPUT_PATH = os.path.join("..", "data", "sample_data", "sample_email.eml")


def main():
    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    with open(OUTPUT_PATH, "w", encoding="utf-8", newline="\n") as f:
        f.write(CONTENT)

    size = os.path.getsize(OUTPUT_PATH)
    print(f"Wrote {size} bytes to {OUTPUT_PATH}")

    if size == 0:
        print("WARNING: file is still 0 bytes — something else is wrong.")
    else:
        print("Looks good. Now run:")
        print("  python -m ingest.email_analyzer ../data/sample_data/sample_email.eml")


if __name__ == "__main__":
    main()