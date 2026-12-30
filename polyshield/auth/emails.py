"""Sending account emails.

Three backends, chosen by MAIL_BACKEND:
  console  - print the email in the terminal (development, no mail server needed)
  memory   - keep it in a list (tests read it from there)
  smtp     - send it for real through the MAIL_* server settings
"""

from flask import current_app, render_template
from flask_mail import Message

from polyshield.extensions import mail


def outbox() -> list[dict]:
    """Emails captured by the "memory" backend."""
    return current_app.extensions.setdefault("polyshield_outbox", [])


def send_email(to: str, subject: str, template: str, **context) -> None:
    body = render_template(f"email/{template}.txt", **context)
    backend = current_app.config["MAIL_BACKEND"]

    if backend == "memory":
        outbox().append({"to": to, "subject": subject, "body": body})
    elif backend == "smtp":
        mail.send(Message(subject=subject, recipients=[to], body=body))
    else:
        divider = "=" * 70
        print(f"\n{divider}\nEMAIL to {to}\nSubject: {subject}\n\n{body}\n{divider}\n", flush=True)
