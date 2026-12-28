"""Zero-dependency transactional email sender (Brevo HTTPS API, Resend HTTPS API, or SMTP)."""

from __future__ import annotations

import json
import os
import re
import smtplib
import socket
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage
from typing import Any


def _parse_from_header(raw_from: str) -> tuple[str, str]:
    """Split 'SitePulse <sitepulse4u@gmail.com>' into ('SitePulse', 'sitepulse4u@gmail.com')."""
    match = re.match(r"^\s*(.*?)\s*<([^>]+)>\s*$", raw_from or "")
    if match:
        name = match.group(1).strip().strip('"') or "SitePulse"
        addr = match.group(2).strip()
        return name, addr
    cleaned = (raw_from or "").strip()
    return "SitePulse", cleaned


def mailer_status() -> dict[str, Any]:
    has_brevo = bool(os.environ.get("BREVO_API_KEY", "").strip())
    has_resend = bool(os.environ.get("RESEND_API_KEY", "").strip())
    has_smtp = bool(
        os.environ.get("SMTP_HOST", "").strip()
        and os.environ.get("SMTP_USER", "").strip()
        and os.environ.get("SMTP_PASS", "").strip()
    )
    provider = "brevo" if has_brevo else ("resend" if has_resend else ("smtp" if has_smtp else "none"))
    return {
        "configured": has_brevo or has_resend or has_smtp,
        "provider": provider,
        "has_admin_reset_key": len(os.environ.get("ADMIN_RESET_KEY", "").strip()) >= 12,
    }


def send_password_reset_email(*, to_email: str, reset_url: str) -> dict[str, Any]:
    """Send a password reset link via Brevo HTTPS API, Resend HTTPS API, or SMTP (stdlib only)."""
    brevo_key = os.environ.get("BREVO_API_KEY", "").strip()
    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    mail_from = (
        os.environ.get("MAIL_FROM", "").strip()
        or os.environ.get("SMTP_USER", "").strip()
        or "SitePulse <onboarding@resend.dev>"
    )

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

    if brevo_key:
        sender_name, sender_email = _parse_from_header(mail_from)
        if not sender_email or "@" not in sender_email:
            raise RuntimeError("Set MAIL_FROM (e.g. SitePulse <sitepulse4u@gmail.com>) to send via Brevo.")
        payload = json.dumps(
            {
                "sender": {"name": sender_name, "email": sender_email},
                "to": [{"email": to_email}],
                "subject": subject,
                "textContent": text_body,
                "htmlContent": html_body,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.brevo.com/v3/smtp/email",
            data=payload,
            method="POST",
            headers={
                "api-key": brevo_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "SitePulse/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return {"sent": True, "provider": "brevo", "id": data.get("messageId", "")}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Brevo email error ({exc.code}): {err_body}") from exc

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

        # Prefer IPv4 address to avoid IPv6 'Network is unreachable' on IPv4-only hosts
        target_host = smtp_host
        try:
            infos = socket.getaddrinfo(smtp_host, smtp_port, socket.AF_INET, socket.SOCK_STREAM)
            if infos:
                target_host = infos[0][4][0]
        except OSError:
            pass

        ctx = ssl.create_default_context()
        if smtp_port == 465:
            server = smtplib.SMTP_SSL(timeout=12, context=ctx)
            server._host = smtp_host  # Preserve SNI hostname when connecting via IPv4
            with server:
                server.connect(target_host, smtp_port)
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        else:
            with smtplib.SMTP(timeout=12) as server:
                server.connect(target_host, smtp_port)
                server._host = smtp_host
                server.starttls(context=ctx)
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        return {"sent": True, "provider": "smtp"}

    return {"sent": False, "provider": "none"}
