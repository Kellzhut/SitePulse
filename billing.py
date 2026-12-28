"""Stripe Checkout, Billing Portal, Webhook HMAC verification, and Demo Checkout fallback."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from db import PLAN_LIMITS, get_account_by_stripe_customer, update_account, update_account_by_stripe_customer


def load_dotenv(env_path: Path | None = None) -> None:
    """Load simple KEY=VALUE lines from .env if present (zero dependencies)."""
    path = env_path or (Path(__file__).resolve().parent / ".env")
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


def stripe_status() -> dict[str, Any]:
    secret_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    webhook_secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()
    price_pro = os.environ.get("STRIPE_PRICE_ID_PRO_MONTHLY", "").strip()
    price_agency = os.environ.get("STRIPE_PRICE_ID_AGENCY_MONTHLY", "").strip()
    live_ready = bool(secret_key and price_pro and price_agency)
    is_test_key = secret_key.startswith("sk_test_") or secret_key.startswith("rk_test_")
    return {
        "mode": "stripe_live" if live_ready else "demo",
        "key_env": "test" if is_test_key else ("live" if secret_key else "none"),
        "has_secret_key": bool(secret_key),
        "has_webhook_secret": bool(webhook_secret),
        "has_pro_price": bool(price_pro),
        "has_agency_price": bool(price_agency),
    }


def _resolve_price_id(plan: str, billing_cycle: str) -> str:
    env_map = {
        ("pro", "monthly"): "STRIPE_PRICE_ID_PRO_MONTHLY",
        ("pro", "annual"): "STRIPE_PRICE_ID_PRO_ANNUAL",
        ("agency", "monthly"): "STRIPE_PRICE_ID_AGENCY_MONTHLY",
        ("agency", "annual"): "STRIPE_PRICE_ID_AGENCY_ANNUAL",
    }
    primary = os.environ.get(env_map.get((plan, billing_cycle), ""), "").strip()
    if primary:
        return primary
    fallback = os.environ.get(env_map.get((plan, "monthly"), ""), "").strip()
    return fallback


def _stripe_post(endpoint: str, form_fields: dict[str, str], secret_key: str) -> dict[str, Any]:
    url = f"https://api.stripe.com/v1/{endpoint.lstrip('/')}"
    data = urllib.parse.urlencode(form_fields).encode("utf-8")
    auth_token = base64.b64encode(f"{secret_key}:".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Authorization": f"Basic {auth_token}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(err_body).get("error", {}).get("message", err_body)
        except json.JSONDecodeError:
            err_msg = err_body
        raise RuntimeError(f"Stripe API error ({exc.code}): {err_msg}") from exc


def create_checkout_session(
    account: dict[str, Any],
    *,
    plan: str,
    billing_cycle: str,
    base_url: str,
    customer_email: str = "",
) -> dict[str, Any]:
    """Create a real Stripe Checkout session when configured, or return a local demo session."""
    if plan not in ("pro", "agency"):
        raise ValueError("Invalid plan. Choose 'pro' or 'agency'.")
    if billing_cycle not in ("monthly", "annual"):
        billing_cycle = "monthly"

    secret_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    price_id = _resolve_price_id(plan, billing_cycle)

    if secret_key and price_id:
        fields = {
            "mode": "subscription",
            "line_items[0][price]": price_id,
            "line_items[0][quantity]": "1",
            "success_url": f"{base_url}/?checkout=success&plan={plan}&session_id={{CHECKOUT_SESSION_ID}}",
            "cancel_url": f"{base_url}/?checkout=canceled",
            "client_reference_id": account["id"],
            "metadata[account_id]": account["id"],
            "metadata[plan]": plan,
            "metadata[billing_cycle]": billing_cycle,
        }
        email_to_use = customer_email.strip() or account.get("email", "").strip()
        if email_to_use:
            fields["customer_email"] = email_to_use
        if account.get("stripe_customer_id"):
            fields.pop("customer_email", None)
            fields["customer"] = account["stripe_customer_id"]

        session = _stripe_post("checkout/sessions", fields, secret_key)
        return {
            "mode": "stripe_live",
            "checkout_url": session.get("url", ""),
            "session_id": session.get("id", ""),
        }

    # Demo Checkout fallback so the full monetization funnel works locally immediately
    plan_info = PLAN_LIMITS[plan]
    unit_price = plan_info["annual_price"] if billing_cycle == "annual" else plan_info["monthly_price"]
    billed_amount = unit_price * 12 if billing_cycle == "annual" else unit_price
    return {
        "mode": "demo",
        "plan": plan,
        "plan_name": plan_info["name"],
        "billing_cycle": billing_cycle,
        "monthly_equivalent": unit_price,
        "billed_today": billed_amount,
        "message": "Stripe keys not configured — running in instant local Demo Checkout mode.",
    }


def _stripe_get(endpoint: str, secret_key: str) -> dict[str, Any]:
    url = f"https://api.stripe.com/v1/{endpoint.lstrip('/')}"
    auth_token = base64.b64encode(f"{secret_key}:".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"Authorization": f"Basic {auth_token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            err_msg = json.loads(err_body).get("error", {}).get("message", err_body)
        except json.JSONDecodeError:
            err_msg = err_body
        raise RuntimeError(f"Stripe API error ({exc.code}): {err_msg}") from exc


def verify_checkout_session(
    account: dict[str, Any],
    session_id: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Verify a completed Stripe Checkout Session on redirect and activate the subscription."""
    secret_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    if not secret_key:
        raise RuntimeError("Stripe secret key is not configured.")
    sid = session_id.strip()
    if not sid.startswith("cs_"):
        raise ValueError("Invalid Stripe checkout session ID.")

    session = _stripe_get(f"checkout/sessions/{urllib.parse.quote(sid, safe='')}", secret_key)
    meta = session.get("metadata") or {}
    ref_account = meta.get("account_id") or session.get("client_reference_id") or ""
    if ref_account and ref_account != account["id"]:
        raise PermissionError("Checkout session does not belong to this workspace.")

    paid = session.get("payment_status") in ("paid", "no_payment_required") or session.get("status") == "complete"
    if not paid:
        return {"activated": False, "status": session.get("payment_status", "unpaid")}

    plan = meta.get("plan", "pro")
    cycle = meta.get("billing_cycle", "monthly")
    email = (session.get("customer_details") or {}).get("email") or session.get("customer_email")
    updated = update_account(
        account["id"],
        email=email,
        plan=plan if plan in ("pro", "agency") else "pro",
        billing_cycle=cycle if cycle in ("monthly", "annual") else "monthly",
        stripe_customer_id=session.get("customer") or "",
        stripe_subscription_id=session.get("subscription") or "",
        db_path=db_path,
    )
    return {"activated": True, "account": updated}


def create_billing_portal_session(account: dict[str, Any], *, base_url: str) -> dict[str, Any]:
    secret_key = os.environ.get("STRIPE_SECRET_KEY", "").strip()
    customer_id = account.get("stripe_customer_id", "").strip()
    if secret_key and customer_id:
        session = _stripe_post(
            "billing_portal/sessions",
            {"customer": customer_id, "return_url": f"{base_url}/"},
            secret_key,
        )
        return {"mode": "stripe_live", "portal_url": session.get("url", "")}
    return {
        "mode": "demo",
        "message": "Demo mode active: manage or cancel your simulated subscription directly inside Account Settings.",
    }


def verify_stripe_signature(payload: bytes, sig_header: str, webhook_secret: str, tolerance: int = 300) -> bool:
    """Verify Stripe-Signature HMAC-SHA256 header using constant-time comparison."""
    if not sig_header or not webhook_secret:
        return False
    parts: dict[str, list[str]] = {}
    for item in sig_header.split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts.setdefault(k, []).append(v)
    timestamps = parts.get("t", [])
    signatures = parts.get("v1", [])
    if not timestamps or not signatures:
        return False
    try:
        ts = int(timestamps[0])
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > tolerance:
        return False

    signed_payload = f"{ts}.".encode("utf-8") + payload
    expected = hmac.new(webhook_secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, sig) for sig in signatures)


def _plan_from_price_id(price_id: str) -> tuple[str | None, str | None]:
    """Reverse-lookup (plan, billing_cycle) from configured STRIPE_PRICE_ID_* env vars."""
    pid = (price_id or "").strip()
    if not pid:
        return None, None
    mapping = [
        ("STRIPE_PRICE_ID_PRO_MONTHLY", "pro", "monthly"),
        ("STRIPE_PRICE_ID_PRO_ANNUAL", "pro", "annual"),
        ("STRIPE_PRICE_ID_AGENCY_MONTHLY", "agency", "monthly"),
        ("STRIPE_PRICE_ID_AGENCY_ANNUAL", "agency", "annual"),
    ]
    for env_key, plan, cycle in mapping:
        if os.environ.get(env_key, "").strip() == pid:
            return plan, cycle
    return None, None


def _extract_invoice_price_id(invoice_obj: dict[str, Any]) -> str:
    lines = (invoice_obj.get("lines") or {}).get("data") or []
    for line in lines:
        price = line.get("price") or {}
        if isinstance(price, dict) and price.get("id"):
            return str(price["id"])
        pricing = (line.get("pricing") or {}).get("price_details") or {}
        if isinstance(pricing, dict) and pricing.get("price"):
            return str(pricing["price"])
    return ""


def handle_stripe_webhook(payload: bytes, sig_header: str, db_path: Path | None = None) -> dict[str, Any]:
    """Verify and process Stripe subscription & invoice lifecycle webhook events."""
    webhook_secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "").strip()
    if not webhook_secret:
        raise RuntimeError("STRIPE_WEBHOOK_SECRET is not configured on the server.")
    if not verify_stripe_signature(payload, sig_header, webhook_secret):
        raise PermissionError("Invalid Stripe webhook signature.")

    event = json.loads(payload.decode("utf-8"))
    event_type = event.get("type", "")
    obj = event.get("data", {}).get("object", {})

    if event_type == "checkout.session.completed":
        meta = obj.get("metadata") or {}
        account_id = meta.get("account_id") or obj.get("client_reference_id") or ""
        plan = meta.get("plan", "pro")
        cycle = meta.get("billing_cycle", "monthly")
        customer_id = obj.get("customer", "")
        sub_id = obj.get("subscription", "")
        email = (obj.get("customer_details") or {}).get("email") or obj.get("customer_email")
        if account_id:
            update_account(
                account_id,
                email=email,
                plan=plan if plan in ("pro", "agency") else "pro",
                billing_cycle=cycle if cycle in ("monthly", "annual") else "monthly",
                stripe_customer_id=customer_id,
                stripe_subscription_id=sub_id,
                db_path=db_path,
            )
            return {"handled": True, "event": event_type, "account_id": account_id, "plan": plan}

    elif event_type == "invoice.paid":
        customer_id = obj.get("customer") or ""
        sub_id = obj.get("subscription") or ((obj.get("parent") or {}).get("subscription_details") or {}).get("subscription") or ""
        if customer_id:
            price_id = _extract_invoice_price_id(obj)
            plan, cycle = _plan_from_price_id(price_id)
            existing = get_account_by_stripe_customer(customer_id, db_path=db_path)
            resolved_plan = plan or (existing["plan"] if existing and existing["plan"] in ("pro", "agency") else "pro")
            if existing:
                update_account(
                    existing["id"],
                    plan=resolved_plan,
                    billing_cycle=cycle or existing.get("billing_cycle") or "monthly",
                    stripe_subscription_id=sub_id or existing.get("stripe_subscription_id") or "",
                    db_path=db_path,
                )
                return {"handled": True, "event": event_type, "customer": customer_id, "plan": resolved_plan}

    elif event_type == "invoice.payment_failed":
        customer_id = obj.get("customer") or ""
        next_attempt = obj.get("next_payment_attempt")
        if customer_id:
            if next_attempt is None:
                # All Stripe automatic retries exhausted — downgrade access cleanly
                update_account_by_stripe_customer(customer_id, plan="free", stripe_subscription_id="", db_path=db_path)
                return {"handled": True, "event": event_type, "downgraded_customer": customer_id}
            return {"handled": True, "event": event_type, "customer": customer_id, "action": "retry_pending"}

    elif event_type == "customer.subscription.updated":
        customer_id = obj.get("customer") or ""
        sub_id = obj.get("id") or ""
        sub_status = (obj.get("status") or "").lower()
        if customer_id:
            if sub_status in ("active", "trialing"):
                items = (obj.get("items") or {}).get("data") or []
                price_id = ((items[0].get("price") or {}).get("id") or "") if items else ""
                plan, cycle = _plan_from_price_id(price_id)
                existing = get_account_by_stripe_customer(customer_id, db_path=db_path)
                if existing:
                    resolved_plan = plan or (existing["plan"] if existing["plan"] in ("pro", "agency") else "pro")
                    update_account(
                        existing["id"],
                        plan=resolved_plan,
                        billing_cycle=cycle or existing.get("billing_cycle") or "monthly",
                        stripe_subscription_id=sub_id,
                        db_path=db_path,
                    )
                    return {"handled": True, "event": event_type, "customer": customer_id, "plan": resolved_plan}
            elif sub_status in ("canceled", "unpaid", "incomplete_expired", "paused"):
                update_account_by_stripe_customer(customer_id, plan="free", stripe_subscription_id="", db_path=db_path)
                return {"handled": True, "event": event_type, "downgraded_customer": customer_id}

    elif event_type in ("customer.subscription.deleted", "customer.subscription.paused"):
        customer_id = obj.get("customer", "")
        if customer_id:
            update_account_by_stripe_customer(customer_id, plan="free", stripe_subscription_id="", db_path=db_path)
            return {"handled": True, "event": event_type, "downgraded_customer": customer_id}

    return {"handled": False, "event": event_type}
