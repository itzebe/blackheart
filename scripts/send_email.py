#!/usr/bin/env python3
"""Send the Morpheus migration alert email via SMTP.

Env: SMTP_HOST, SMTP_PORT (default 587), SMTP_USER, SMTP_PASS,
     SMTP_FROM (default = SMTP_USER), MAIL_TO (default jonathanebi05@gmail.com).
Args: [subject] [body]
Exit 0 if sent, or if SMTP is not configured (a note is printed); 1 on send failure.
"""
import os
import smtplib
import sys
from email.message import EmailMessage


def main() -> int:
    subject = sys.argv[1] if len(sys.argv) > 1 else "Morpheus migration alert"
    body = sys.argv[2] if len(sys.argv) > 2 else "Morpheus migration alert."
    host = os.environ.get("SMTP_HOST")
    user = os.environ.get("SMTP_USER")
    pw = os.environ.get("SMTP_PASS")
    sender = os.environ.get("SMTP_FROM") or user
    to = os.environ.get("MAIL_TO") or "jonathanebi05@gmail.com"
    if not (host and user and pw):
        print("SMTP not configured (set SMTP_HOST/SMTP_USER/SMTP_PASS/SMTP_FROM/MAIL_TO); skipping email")
        return 0
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    port = int(os.environ.get("SMTP_PORT") or 587)
    try:
        with smtplib.SMTP(host, port, timeout=30) as s:
            s.starttls()
            s.login(user, pw)
            s.send_message(msg)
    except Exception as exc:  # noqa: BLE001
        print(f"email send failed: {exc}")
        return 1
    print(f"email sent to {to}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
