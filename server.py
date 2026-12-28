"""SitePulse HTTP Server — Website Performance, SEO & Accessibility Audit Micro-SaaS."""

from __future__ import annotations

import hmac
import json
import mimetypes
import os
import re
import sys
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from audit_engine import SAMPLE_SITES, analyze_html, apply_plan_gating, fetch_url_for_audit
from billing import (
    create_billing_portal_session,
    create_checkout_session,
    handle_stripe_webhook,
    load_dotenv,
    stripe_status,
    verify_checkout_session,
)
from db import (
    PLAN_LIMITS,
    admin_reset_password,
    authenticate_account,
    create_password_reset_token,
    db_backend_status,
    get_audit,
    get_or_create_account,
    init_db,
    list_audits,
    list_leads,
    redeem_password_reset_token,
    register_account,
    save_audit,
    save_lead,
    update_account,
)
from mailer import mailer_status, send_password_reset_email

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
SESSION_COOKIE = "sp_session"
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    ),
}


def _sanitize_account(acct: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": acct["id"],
        "email": acct["email"],
        "plan": acct["plan"],
        "billing_cycle": acct["billing_cycle"],
        "agency_name": acct["agency_name"],
        "agency_tagline": acct["agency_tagline"],
        "limits": acct["limits"],
        "audits_this_month": acct["audits_this_month"],
        "leads_count": acct["leads_count"],
        "has_stripe_customer": bool(acct.get("stripe_customer_id")),
        "has_password": bool(acct.get("has_password") or acct.get("password_hash")),
    }


def make_handler(db_path: Path | None = None):
    """Create a request handler class bound to an optional custom SQLite path (useful for tests)."""

    class SitePulseHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if os.environ.get("SITEPULSE_QUIET") != "1":
                super().log_message(format, *args)

        def _get_session_token(self) -> str | None:
            raw = self.headers.get("Cookie", "")
            if not raw:
                return None
            jar = cookies.SimpleCookie()
            try:
                jar.load(raw)
            except cookies.CookieError:
                return None
            morsel = jar.get(SESSION_COOKIE)
            return morsel.value if morsel else None

        def _resolve_account(self) -> tuple[dict[str, Any], bool]:
            existing = self._get_session_token()
            acct = get_or_create_account(existing, db_path=db_path)
            is_new = existing != acct["session_token"]
            return acct, is_new

        def _base_url(self) -> str:
            host = self.headers.get("Host") or "127.0.0.1:8080"
            proto = self.headers.get("X-Forwarded-Proto", "http")
            return f"{proto}://{host}"

        def _read_body(self) -> bytes:
            length_str = self.headers.get("Content-Length", "0")
            try:
                length = int(length_str)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("Request body too large (max 2 MB).")
            return self.rfile.read(length) if length > 0 else b""

        def _read_json(self) -> dict[str, Any]:
            raw = self._read_body()
            if not raw:
                return {}
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError("Malformed JSON payload.") from exc
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object.")
            return parsed

        def _send_headers(
            self,
            status: int,
            content_type: str,
            body_len: int,
            *,
            set_session: str | None = None,
            cache_control: str = "no-store",
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(body_len))
            self.send_header("Cache-Control", cache_control)
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            if set_session:
                secure_flag = "; Secure" if self.headers.get("X-Forwarded-Proto", "").lower() == "https" else ""
                self.send_header(
                    "Set-Cookie",
                    f"{SESSION_COOKIE}={set_session}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{secure_flag}",
                )
            self.end_headers()

        def _send_json(self, status: int, data: dict[str, Any], *, set_session: str | None = None) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self._send_headers(status, "application/json; charset=utf-8", len(raw), set_session=set_session)
            self.wfile.write(raw)

        def _serve_static(self, rel_path: str) -> None:
            safe_rel = rel_path.lstrip("/")
            if not safe_rel:
                safe_rel = "index.html"
            target = (STATIC_DIR / safe_rel).resolve()
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
                self._send_json(404, {"error": "Not found"})
                return
            mime, _ = mimetypes.guess_type(str(target))
            content_type = mime or "application/octet-stream"
            if content_type.startswith("text/") or content_type in ("application/javascript", "image/svg+xml"):
                content_type += "; charset=utf-8"
            raw = target.read_bytes()
            cache = "public, max-age=300" if safe_rel != "index.html" else "no-cache"
            self._send_headers(200, content_type, len(raw), cache_control=cache)
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": "sitepulse",
                        "billing": stripe_status(),
                        "database": db_backend_status(db_path),
                        "mailer": mailer_status(),
                    },
                )
                return

            if path == "/api/bootstrap":
                acct, is_new = self._resolve_account()
                samples = [
                    {"id": k, "label": v["label"], "url": v["url"]}
                    for k, v in SAMPLE_SITES.items()
                ]
                samples.append(
                    {
                        "id": "self",
                        "label": "sitepulse.app (This App — Live Self-Audit)",
                        "url": self._base_url(),
                    }
                )
                payload = {
                    "account": _sanitize_account(acct),
                    "plans": PLAN_LIMITS,
                    "billing": stripe_status(),
                    "database": db_backend_status(db_path),
                    "mailer": mailer_status(),
                    "samples": samples,
                    "audits": list_audits(acct["id"], limit=20, db_path=db_path),
                    "leads": list_leads(acct["id"], limit=50, db_path=db_path),
                }
                self._send_json(200, payload, set_session=acct["session_token"] if is_new else None)
                return

            if path.startswith("/api/audits/"):
                audit_id = path.removeprefix("/api/audits/").strip("/")
                acct, is_new = self._resolve_account()
                audit = get_audit(acct["id"], audit_id, db_path=db_path)
                if not audit:
                    self._send_json(404, {"error": "Audit not found"})
                    return
                gated = apply_plan_gating(audit, acct["limits"])
                self._send_json(
                    200,
                    {"audit": gated, "account": _sanitize_account(acct)},
                    set_session=acct["session_token"] if is_new else None,
                )
                return

            if path == "/" or path == "/index.html":
                self._serve_static("index.html")
                return

            if path == "/privacy":
                self._serve_static("privacy.html")
                return

            if path == "/terms":
                self._serve_static("terms.html")
                return

            if path == "/favicon.ico":
                self._serve_static("favicon.svg")
                return

            if path.startswith("/static/"):
                self._serve_static(path.removeprefix("/static/"))
                return

            self._send_json(404, {"error": "Endpoint not found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/api/webhooks/stripe":
                try:
                    raw = self._read_body()
                    sig = self.headers.get("Stripe-Signature", "")
                    result = handle_stripe_webhook(raw, sig, db_path=db_path)
                    self._send_json(200, {"received": True, **result})
                except PermissionError as exc:
                    self._send_json(400, {"error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            acct, is_new = self._resolve_account()
            cookie_out = acct["session_token"] if is_new else None

            try:
                body = self._read_json()
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)}, set_session=cookie_out)
                return

            if path == "/api/auth/register":
                email = str(body.get("email", "")).strip()
                password = str(body.get("password", ""))
                if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                    self._send_json(400, {"error": "Please enter a valid email address."}, set_session=cookie_out)
                    return
                if len(password) < 8:
                    self._send_json(400, {"error": "Password must be at least 8 characters long."}, set_session=cookie_out)
                    return
                try:
                    registered = register_account(acct["id"], email=email, password=password, db_path=db_path)
                except ValueError as exc:
                    self._send_json(409, {"error": str(exc)}, set_session=cookie_out)
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "account": _sanitize_account(registered),
                        "audits": list_audits(registered["id"], limit=20, db_path=db_path),
                        "leads": list_leads(registered["id"], limit=50, db_path=db_path),
                    },
                    set_session=registered["session_token"],
                )
                return

            if path == "/api/auth/login":
                email = str(body.get("email", "")).strip()
                password = str(body.get("password", ""))
                if not email or not password:
                    self._send_json(400, {"error": "Email and password are required."}, set_session=cookie_out)
                    return
                authed = authenticate_account(email, password, db_path=db_path)
                if not authed:
                    self._send_json(401, {"error": "Invalid email or password."}, set_session=cookie_out)
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "account": _sanitize_account(authed),
                        "audits": list_audits(authed["id"], limit=20, db_path=db_path),
                        "leads": list_leads(authed["id"], limit=50, db_path=db_path),
                    },
                    set_session=authed["session_token"],
                )
                return

            if path == "/api/auth/logout":
                fresh = get_or_create_account(None, db_path=db_path)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "account": _sanitize_account(fresh),
                        "audits": [],
                        "leads": [],
                    },
                    set_session=fresh["session_token"],
                )
                return

            if path == "/api/auth/forgot-password":
                email = str(body.get("email", "")).strip()
                if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                    self._send_json(400, {"error": "Please enter a valid email address."}, set_session=cookie_out)
                    return
                m_status = mailer_status()
                if not m_status["configured"]:
                    self._send_json(
                        503,
                        {
                            "error": (
                                "Password reset email delivery isn't configured yet on this server. "
                                "Site owners can add RESEND_API_KEY (or SMTP settings) in Render for automatic reset emails, "
                                "or use Founder Recovery Key below."
                            ),
                            "mailer_unconfigured": True,
                        },
                        set_session=cookie_out,
                    )
                    return
                created = create_password_reset_token(email, db_path=db_path)
                if created:
                    raw_token, _ = created
                    reset_url = f"{self._base_url()}/?reset_token={quote(raw_token, safe='')}"
                    try:
                        send_password_reset_email(to_email=email, reset_url=reset_url)
                    except Exception as exc:
                        self._send_json(502, {"error": f"Could not send reset email: {exc}"}, set_session=cookie_out)
                        return
                # Always return a uniform response to prevent email enumeration
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "message": "If an account exists for that email, a password reset link has been sent (check spam/promotions too).",
                    },
                    set_session=cookie_out,
                )
                return

            if path == "/api/auth/reset-password":
                token = str(body.get("token", "")).strip()
                new_password = str(body.get("password", ""))
                if not token:
                    self._send_json(400, {"error": "Missing password reset token."}, set_session=cookie_out)
                    return
                if len(new_password) < 8:
                    self._send_json(400, {"error": "New password must be at least 8 characters long."}, set_session=cookie_out)
                    return
                updated = redeem_password_reset_token(token, new_password, db_path=db_path)
                if not updated:
                    self._send_json(
                        400,
                        {"error": "This password reset link is invalid or has expired. Please request a new one."},
                        set_session=cookie_out,
                    )
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "account": _sanitize_account(updated),
                        "audits": list_audits(updated["id"], limit=20, db_path=db_path),
                        "leads": list_leads(updated["id"], limit=50, db_path=db_path),
                    },
                    set_session=updated["session_token"],
                )
                return

            if path == "/api/auth/admin-reset":
                configured_key = os.environ.get("ADMIN_RESET_KEY", "").strip()
                if len(configured_key) < 12:
                    self._send_json(
                        503,
                        {"error": "ADMIN_RESET_KEY (12+ chars) is not configured in the server environment."},
                        set_session=cookie_out,
                    )
                    return
                provided_key = str(body.get("recovery_key", "")).strip()
                if not provided_key or not hmac.compare_digest(provided_key, configured_key):
                    self._send_json(403, {"error": "Invalid recovery key."}, set_session=cookie_out)
                    return
                email = str(body.get("email", "")).strip()
                new_password = str(body.get("password", ""))
                if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                    self._send_json(400, {"error": "Please enter a valid email address."}, set_session=cookie_out)
                    return
                if len(new_password) < 8:
                    self._send_json(400, {"error": "New password must be at least 8 characters long."}, set_session=cookie_out)
                    return
                updated = admin_reset_password(email, new_password, db_path=db_path)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "account": _sanitize_account(updated),
                        "audits": list_audits(updated["id"], limit=20, db_path=db_path),
                        "leads": list_leads(updated["id"], limit=50, db_path=db_path),
                    },
                    set_session=updated["session_token"],
                )
                return

            if path == "/api/audit":
                self._handle_audit(acct, body, cookie_out)
                return

            if path == "/api/checkout/create-session":
                try:
                    plan = str(body.get("plan", "pro")).lower()
                    cycle = str(body.get("billing_cycle", "monthly")).lower()
                    email = str(body.get("email", "")).strip()
                    if email and not acct.get("email"):
                        acct = update_account(acct["id"], email=email, db_path=db_path) or acct
                    session = create_checkout_session(
                        acct,
                        plan=plan,
                        billing_cycle=cycle,
                        base_url=self._base_url(),
                        customer_email=email,
                    )
                    self._send_json(200, session, set_session=cookie_out)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)}, set_session=cookie_out)
                except Exception as exc:
                    self._send_json(502, {"error": str(exc)}, set_session=cookie_out)
                return

            if path == "/api/checkout/demo-complete":
                if stripe_status()["mode"] != "demo":
                    self._send_json(
                        403,
                        {"error": "Demo checkout is disabled when live Stripe keys are configured."},
                        set_session=cookie_out,
                    )
                    return
                plan = str(body.get("plan", "pro")).lower()
                cycle = str(body.get("billing_cycle", "monthly")).lower()
                email = str(body.get("email", "")).strip()
                if plan not in ("pro", "agency"):
                    self._send_json(400, {"error": "Invalid plan."}, set_session=cookie_out)
                    return
                updated = update_account(
                    acct["id"],
                    email=email or acct.get("email") or "founder@example.com",
                    plan=plan,
                    billing_cycle=cycle if cycle in ("monthly", "annual") else "monthly",
                    db_path=db_path,
                )
                self._send_json(
                    200,
                    {"ok": True, "account": _sanitize_account(updated)},
                    set_session=cookie_out,
                )
                return

            if path == "/api/checkout/verify-session":
                try:
                    sid = str(body.get("session_id", "")).strip()
                    result = verify_checkout_session(acct, sid, db_path=db_path)
                    if result.get("activated") and result.get("account"):
                        self._send_json(
                            200,
                            {"activated": True, "account": _sanitize_account(result["account"])},
                            set_session=cookie_out,
                        )
                    else:
                        self._send_json(200, {"activated": False, "status": result.get("status", "pending")}, set_session=cookie_out)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)}, set_session=cookie_out)
                except PermissionError as exc:
                    self._send_json(403, {"error": str(exc)}, set_session=cookie_out)
                except Exception as exc:
                    self._send_json(502, {"error": str(exc)}, set_session=cookie_out)
                return

            if path == "/api/billing/portal":
                try:
                    res = create_billing_portal_session(acct, base_url=self._base_url())
                    self._send_json(200, res, set_session=cookie_out)
                except Exception as exc:
                    self._send_json(502, {"error": str(exc)}, set_session=cookie_out)
                return

            if path == "/api/account/update":
                email = body.get("email")
                agency_name = body.get("agency_name")
                agency_tagline = body.get("agency_tagline")
                downgrade = body.get("downgrade_to_free") is True

                if email is not None and email != "" and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", str(email)):
                    self._send_json(400, {"error": "Please enter a valid email address."}, set_session=cookie_out)
                    return

                new_plan = None
                if downgrade:
                    if stripe_status()["mode"] != "demo":
                        self._send_json(
                            400,
                            {"error": "Use the Stripe Billing Portal to cancel a live subscription."},
                            set_session=cookie_out,
                        )
                        return
                    new_plan = "free"

                if (agency_name is not None or agency_tagline is not None) and acct["plan"] != "agency":
                    self._send_json(
                        403,
                        {"error": "White-label agency branding requires the Agency plan."},
                        set_session=cookie_out,
                    )
                    return

                updated = update_account(
                    acct["id"],
                    email=str(email) if email is not None else None,
                    plan=new_plan,
                    agency_name=str(agency_name) if agency_name is not None else None,
                    agency_tagline=str(agency_tagline) if agency_tagline is not None else None,
                    db_path=db_path,
                )
                self._send_json(
                    200,
                    {"ok": True, "account": _sanitize_account(updated)},
                    set_session=cookie_out,
                )
                return

            if path == "/api/leads":
                email = str(body.get("email", "")).strip()
                if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                    self._send_json(400, {"error": "Please enter a valid work email."}, set_session=cookie_out)
                    return
                target = str(body.get("audited_target", "Website Audit")).strip()
                score = int(body.get("overall_score", 0))
                est_loss = int(body.get("est_monthly_loss", 0))
                lead = save_lead(acct["id"], email, target, score, est_loss, db_path=db_path)
                if not acct.get("email"):
                    update_account(acct["id"], email=email, db_path=db_path)
                self._send_json(
                    200,
                    {"ok": True, "lead": lead, "leads": list_leads(acct["id"], limit=50, db_path=db_path)},
                    set_session=cookie_out,
                )
                return

            self._send_json(404, {"error": "Endpoint not found"}, set_session=cookie_out)

        def _handle_audit(self, acct: dict[str, Any], body: dict[str, Any], cookie_out: str | None) -> None:
            limit = int(acct["limits"]["monthly_audits"])
            if acct["audits_this_month"] >= limit:
                self._send_json(
                    402,
                    {
                        "error": f"You've used all {limit} free audits this month. Upgrade to Pro for unlimited audits and full fix code.",
                        "upgrade_required": True,
                    },
                    set_session=cookie_out,
                )
                return

            mode = str(body.get("mode", "url")).lower()
            try:
                if mode == "sample":
                    sample_id = str(body.get("sample_id", "shopflow")).lower()
                    if sample_id == "self":
                        html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
                        result = analyze_html(
                            html,
                            target_label="SitePulse (Live Self-Audit)",
                            target_url="https://sitepulse.app/",
                            headers={
                                **{k.lower(): v for k, v in SECURITY_HEADERS.items()},
                                "strict-transport-security": "max-age=31536000; includeSubDomains",
                            },
                            ttfb_ms=42,
                            source_type="sample",
                        )
                    elif sample_id in SAMPLE_SITES:
                        sample = SAMPLE_SITES[sample_id]
                        result = analyze_html(
                            sample["html"],
                            target_label=sample["label"],
                            target_url=sample["url"],
                            headers=sample["headers"],
                            ttfb_ms=sample["ttfb_ms"],
                            source_type="sample",
                        )
                    else:
                        raise ValueError("Unknown sample site selected.")
                elif mode == "html":
                    raw_html = str(body.get("html", "")).strip()
                    if len(raw_html) < 20:
                        raise ValueError("Please paste at least 20 characters of HTML to audit.")
                    label = str(body.get("label", "")).strip() or "Custom HTML Audit"
                    result = analyze_html(
                        raw_html,
                        target_label=label[:120],
                        target_url="",
                        headers=None,
                        ttfb_ms=None,
                        source_type="html",
                    )
                elif mode == "url":
                    raw_url = str(body.get("url", "")).strip()
                    if not raw_url:
                        raise ValueError("Please enter a website URL to scan.")
                    fetched = fetch_url_for_audit(raw_url)
                    parsed_u = urlparse(fetched["final_url"])
                    result = analyze_html(
                        fetched["html"],
                        target_label=parsed_u.netloc or raw_url,
                        target_url=fetched["final_url"],
                        headers=fetched["headers"],
                        ttfb_ms=fetched["ttfb_ms"],
                        source_type="url",
                    )
                else:
                    raise ValueError("Unsupported audit mode.")
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)}, set_session=cookie_out)
                return
            except RuntimeError as exc:
                self._send_json(422, {"error": str(exc)}, set_session=cookie_out)
                return

            saved = save_audit(acct["id"], result, db_path=db_path)
            refreshed = get_or_create_account(acct["session_token"], db_path=db_path)
            gated = apply_plan_gating(saved, refreshed["limits"])
            self._send_json(
                200,
                {
                    "audit": gated,
                    "account": _sanitize_account(refreshed),
                    "audits": list_audits(refreshed["id"], limit=20, db_path=db_path),
                },
                set_session=cookie_out,
            )

    return SitePulseHandler


def run_server(host: str = "127.0.0.1", port: int = 8080) -> None:
    load_dotenv()
    init_db()
    server = ThreadingHTTPServer((host, port), make_handler())
    billing_mode = stripe_status()["mode"]
    print(f"SitePulse running at http://{host}:{port} (billing mode: {billing_mode})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SitePulse...", flush=True)
        server.server_close()


if __name__ == "__main__":
    host_arg = os.environ.get("HOST", "127.0.0.1")
    port_arg = int(os.environ.get("PORT", sys.argv[1] if len(sys.argv) > 1 else "8080"))
    run_server(host_arg, port_arg)
