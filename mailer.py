"""Zero-dependency transactional email sender (Resend API or SMTP) for password resets."""

from __future__ import annotations

import json
import os
import smtplib
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Any


def mailer_status() -> dict[str, Any]:
    has_resend = bool(os.environ.get("RESEND_API_KEY", "").strip())
    has_smtp = bool(
        os.environ.get("SMTP_HOST", "").strip()
        and os.environ.get("SMTP_USER", "").strip()
        and os.environ.get("SMTP_PASS", "").strip()
    )
    provider = "resend" if has_resend else ("smtp" if has_smtp else "none")
    return {
        "configured": has_resend or has_smtp,
        "provider": provider,
        "has_admin_reset_key": len(os.environ.get("ADMIN_RESET_KEY", "").strip()) >= 12,
    }


def send_password_reset_email(*, to_email: str, reset_url: str) -> dict[str, Any]:
    """Send a password reset link via Resend HTTP API or SMTP (stdlib only)."""
    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    mail_from = os.environ.get("MAIL_FROM", "").strip() or os.environ.get("SMTP_USER", "").strip() or "SitePulse <onboarding@resend.dev>"

    subject = "Reset your SitePulse password"
    text_body = (
        "Hi,\n\n"
        "We received a request to reset your SitePulse password.\n\n"
        f"Click this link to set a new password (valid for 30 minutes):\n{reset_url}\n\n"
        "If you didn't request this, you can safely ignore this email.\n\n"
        "— SitePulse"
    )
    html_body = (
        "<div style='font-family:system-ui,-apple-system,sans-serif;max-width:520px;margin:0 auto;color:#0f172a'>"
        "<h2 style='margin-bottom:8px'>Reset your SitePulse password</h2>"
        "<p style='color:#475569'>Click the button below to choose a new password. This link expires in 30 minutes and can only be used once.</p>"
        f"<p style='margin:24px 0'><a href='{reset_url}' style='background:#4338ca;color:#ffffff;padding:12px 20px;border-radius:10px;text-decoration:none;font-weight:700;display:inline-block'>Reset Password</a></p>"
        "<p style='font-size:13px;color:#64748b'>If you didn't request a password reset, you can safely ignore this email.</p>"
        "</div>"
    )

    if resend_key:
        payload = json.dumps(
            {
                "from": mail_from,
                "to": [to_email],
                "subject": subject,
                "text": text_body,
                "html": html_body,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.resend.com/emails",
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {resend_key}",
                "Content-Type": "application/json",
                "User-Agent": "SitePulse/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return {"sent": True, "provider": "resend", "id": data.get("id", "")}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Email delivery error ({exc.code}): {err_body}") from exc

    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "465").strip() or "465")

    if smtp_host and smtp_user and smtp_pass:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = mail_from
        msg["To"] = to_email
        msg.set_content(text_body)
        msg.add_alternative(html_body, subtype="html")

        ctx = ssl.create_default_context()
        if smtp_port == 465:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, context=ctx, timeout=12) as server:
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=12) as server:
                server.starttls(context=ctx)
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        return {"sent": True, "provider": "smtp"}

    return {"sent": False, "provider": "none"}
