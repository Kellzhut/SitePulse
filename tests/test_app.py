"""End-to-end and unit tests for SitePulse Micro-SaaS."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from audit_engine import SAMPLE_SITES, analyze_html
from billing import verify_stripe_signature
from db import create_password_reset_token, init_db
from server import STATIC_DIR, make_handler


class SitePulseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test.db"
        init_db(self.db_path)
        os.environ["SITEPULSE_QUIET"] = "1"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.db_path))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cookie = ""

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmpdir.cleanup()

    def _req(self, method: str, path: str, body: dict | bytes | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        payload: bytes | None = None
        if isinstance(body, dict):
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            payload = body
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        set_cookie = resp.getheader("Set-Cookie")
        if set_cookie and "sp_session=" in set_cookie:
            self.cookie = set_cookie.split(";", 1)[0]
        status = resp.status
        resp_headers = dict(resp.getheaders())
        conn.close()
        return status, resp_headers, raw

    def test_self_audit_scores_perfect_or_a_plus(self) -> None:
        html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        result = analyze_html(
            html,
            target_label="SitePulse",
            target_url="https://sitepulse.app/",
            headers={
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
            },
            ttfb_ms=45,
        )
        self.assertGreaterEqual(result["overall_score"], 95, f"Unexpected issues: {result['issues']}")
        self.assertEqual(result["grade"], "A+")

    def test_shopflow_sample_detects_key_issues(self) -> None:
        sample = SAMPLE_SITES["shopflow"]
        res = analyze_html(
            sample["html"],
            target_label=sample["label"],
            target_url=sample["url"],
            headers=sample["headers"],
            ttfb_ms=sample["ttfb_ms"],
        )
        titles = " | ".join(i["title"] for i in res["issues"])
        self.assertIn("render-blocking", titles)
        self.assertIn("lazy-loaded", titles)
        self.assertIn("alt attributes", titles)
        self.assertIn("lang attribute", titles)
        self.assertLess(res["overall_score"], 65)

    def test_freemium_paywall_and_demo_upgrade_flow(self) -> None:
        status, _, raw = self._req("GET", "/api/bootstrap")
        self.assertEqual(status, 200)
        boot = json.loads(raw)
        self.assertEqual(boot["account"]["plan"], "free")
        self.assertEqual(boot["billing"]["mode"], "demo")

        # Run free audit -> should lock issues beyond top 3 and hide fix code
        status, _, raw = self._req("POST", "/api/audit", {"mode": "sample", "sample_id": "shopflow"})
        self.assertEqual(status, 200)
        data = json.loads(raw)
        audit = data["audit"]
        self.assertFalse(audit["fixes_unlocked"])
        self.assertGreater(audit["locked_issues_count"], 0)
        self.assertEqual(audit["issues"][0]["fix_snippet"], "")

        # Complete demo checkout to Pro
        status, _, raw = self._req(
            "POST",
            "/api/checkout/demo-complete",
            {"plan": "pro", "billing_cycle": "monthly", "email": "founder@acme.io"},
        )
        self.assertEqual(status, 200)
        upgraded = json.loads(raw)
        self.assertEqual(upgraded["account"]["plan"], "pro")

        # Reload same audit -> all issues & fix snippets now unlocked!
        status, _, raw = self._req("GET", f"/api/audits/{audit['id']}")
        self.assertEqual(status, 200)
        reloaded = json.loads(raw)["audit"]
        self.assertTrue(reloaded["fixes_unlocked"])
        self.assertEqual(reloaded["locked_issues_count"], 0)
        self.assertTrue(reloaded["issues"][0]["fix_snippet"])

    def test_free_tier_quota_enforced_after_3_audits(self) -> None:
        for _ in range(3):
            status, _, _ = self._req("POST", "/api/audit", {"mode": "sample", "sample_id": "apexsaas"})
            self.assertEqual(status, 200)
        status, _, raw = self._req("POST", "/api/audit", {"mode": "sample", "sample_id": "shopflow"})
        self.assertEqual(status, 402)
        self.assertTrue(json.loads(raw).get("upgrade_required"))

    def test_lead_capture_and_agency_white_label(self) -> None:
        self._req("GET", "/api/bootstrap")
        # White-label blocked before Agency tier
        status, _, _ = self._req("POST", "/api/account/update", {"agency_name": "Turbo Agency"})
        self.assertEqual(status, 403)

        # Upgrade to Agency
        status, _, _ = self._req(
            "POST",
            "/api/checkout/demo-complete",
            {"plan": "agency", "billing_cycle": "annual", "email": "owner@turbo.agency"},
        )
        self.assertEqual(status, 200)

        # Save white-label settings
        status, _, raw = self._req(
            "POST",
            "/api/account/update",
            {"agency_name": "Turbo Digital", "agency_tagline": "Speed & SEO Retainers"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["account"]["agency_name"], "Turbo Digital")

        # Capture lead
        status, _, raw = self._req(
            "POST",
            "/api/leads",
            {
                "email": "prospect@shop.co",
                "audited_target": "shop.co",
                "overall_score": 54,
                "est_monthly_loss": 3800,
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(raw)["leads"]), 1)

    def test_customer_register_logout_login_preserves_pro_plan_and_audits(self) -> None:
        # Start as guest, run an audit, upgrade to Pro
        self._req("GET", "/api/bootstrap")
        status, _, raw = self._req("POST", "/api/audit", {"mode": "sample", "sample_id": "shopflow"})
        self.assertEqual(status, 200)
        audit_id = json.loads(raw)["audit"]["id"]

        status, _, _ = self._req(
            "POST",
            "/api/checkout/demo-complete",
            {"plan": "pro", "billing_cycle": "monthly", "email": "owner@brand.co"},
        )
        self.assertEqual(status, 200)

        # Register email + password -> keeps Pro plan & audit history
        status, _, raw = self._req(
            "POST",
            "/api/auth/register",
            {"email": "owner@brand.co", "password": "strongpassword123"},
        )
        self.assertEqual(status, 200)
        reg = json.loads(raw)
        self.assertTrue(reg["account"]["has_password"])
        self.assertEqual(reg["account"]["plan"], "pro")
        self.assertEqual(len(reg["audits"]), 1)

        # Logout -> becomes fresh guest Starter account
        status, _, raw = self._req("POST", "/api/auth/logout", {})
        self.assertEqual(status, 200)
        out = json.loads(raw)
        self.assertEqual(out["account"]["plan"], "free")
        self.assertFalse(out["account"]["has_password"])
        self.assertEqual(len(out["audits"]), 0)

        # Duplicate registration rejected
        status, _, _ = self._req(
            "POST",
            "/api/auth/register",
            {"email": "owner@brand.co", "password": "anotherpassword"},
        )
        self.assertEqual(status, 409)

        # Wrong password rejected
        status, _, _ = self._req(
            "POST",
            "/api/auth/login",
            {"email": "owner@brand.co", "password": "wrongpassword"},
        )
        self.assertEqual(status, 401)

        # Correct login restores Pro plan & saved audit!
        status, _, raw = self._req(
            "POST",
            "/api/auth/login",
            {"email": "owner@brand.co", "password": "strongpassword123"},
        )
        self.assertEqual(status, 200)
        logged = json.loads(raw)
        self.assertEqual(logged["account"]["plan"], "pro")
        self.assertEqual(logged["audits"][0]["id"], audit_id)

    def test_password_reset_token_and_admin_recovery_flow(self) -> None:
        # Register an account with initial password
        self._req("GET", "/api/bootstrap")
        status, _, _ = self._req(
            "POST",
            "/api/auth/register",
            {"email": "resetme@sitepulse.test", "password": "oldpassword123"},
        )
        self.assertEqual(status, 200)
        self._req("POST", "/api/auth/logout", {})

        # Create a 1-time reset token directly via db helper and redeem via HTTP
        created = create_password_reset_token("resetme@sitepulse.test", db_path=self.db_path)
        self.assertIsNotNone(created)
        raw_token, _ = created

        # Redeem with valid new password -> succeeds and signs user in
        status, _, raw = self._req(
            "POST",
            "/api/auth/reset-password",
            {"token": raw_token, "password": "brandnewpassword456"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["account"]["email"], "resetme@sitepulse.test")

        # Reusing the same token must fail (single-use)
        status, _, _ = self._req(
            "POST",
            "/api/auth/reset-password",
            {"token": raw_token, "password": "thirdpassword789"},
        )
        self.assertEqual(status, 400)

        # Old password rejected, new password works
        self._req("POST", "/api/auth/logout", {})
        status, _, _ = self._req(
            "POST",
            "/api/auth/login",
            {"email": "resetme@sitepulse.test", "password": "oldpassword123"},
        )
        self.assertEqual(status, 401)
        status, _, _ = self._req(
            "POST",
            "/api/auth/login",
            {"email": "resetme@sitepulse.test", "password": "brandnewpassword456"},
        )
        self.assertEqual(status, 200)

        # Admin Recovery Key flow (for instant owner unlock without SMTP)
        os.environ["ADMIN_EMAILS"] = "resetme@sitepulse.test"
        os.environ["ADMIN_RESET_KEY"] = "super-secret-recovery-key-99"
        try:
            self._req("POST", "/api/auth/logout", {})
            # Wrong key rejected
            status, _, _ = self._req(
                "POST",
                "/api/auth/admin-reset",
                {
                    "email": "resetme@sitepulse.test",
                    "recovery_key": "wrong-key-attempt",
                    "password": "recoveredpassword999",
                },
            )
            self.assertEqual(status, 403)

            # Right key succeeds and preserves Agency access
            status, _, raw = self._req(
                "POST",
                "/api/auth/admin-reset",
                {
                    "email": "resetme@sitepulse.test",
                    "recovery_key": "super-secret-recovery-key-99",
                    "password": "recoveredpassword999",
                },
            )
            self.assertEqual(status, 200)
            acct = json.loads(raw)["account"]
            self.assertEqual(acct["plan"], "agency")
            self.assertEqual(acct["email"], "resetme@sitepulse.test")
        finally:
            os.environ.pop("ADMIN_EMAILS", None)
            os.environ.pop("ADMIN_RESET_KEY", None)

    def test_admin_email_gets_free_agency_access_after_registering(self) -> None:
        os.environ["ADMIN_EMAILS"] = "founder@sitepulse.test"
        try:
            self._req("GET", "/api/bootstrap")
            status, _, raw = self._req(
                "POST",
                "/api/auth/register",
                {"email": "founder@sitepulse.test", "password": "founderpassword123"},
            )
            self.assertEqual(status, 200)
            acct = json.loads(raw)["account"]
            self.assertEqual(acct["plan"], "agency")
            self.assertTrue(acct["limits"]["code_fixes"])
            self.assertTrue(acct["limits"]["white_label"])
        finally:
            os.environ.pop("ADMIN_EMAILS", None)

    def test_trust_pages_favicon_and_og_card_served(self) -> None:
        for route, expected_text in [
            ("/privacy", "Privacy Policy"),
            ("/terms", "14-Day Refund Policy"),
            ("/favicon.ico", "<svg"),
            ("/static/favicon.svg", "<svg"),
            ("/static/og-preview.svg", "SitePulse"),
        ]:
            status, _, raw = self._req("GET", route)
            self.assertEqual(status, 200, f"Route {route} returned {status}")
            self.assertIn(expected_text, raw.decode("utf-8"))

    def test_stripe_webhook_hmac_verification_and_plan_activation(self) -> None:
        status, _, raw = self._req("GET", "/api/bootstrap")
        account_id = json.loads(raw)["account"]["id"]

        secret = "whsec_test_1234567890"
        os.environ["STRIPE_WEBHOOK_SECRET"] = secret
        try:
            event = {
                "type": "checkout.session.completed",
                "data": {
                    "object": {
                        "customer": "cus_test_999",
                        "subscription": "sub_test_999",
                        "client_reference_id": account_id,
                        "customer_details": {"email": "buyer@startup.io"},
                        "metadata": {"account_id": account_id, "plan": "agency", "billing_cycle": "monthly"},
                    }
                },
            }
            payload = json.dumps(event).encode("utf-8")
            ts = int(time.time())
            sig = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()

            # Verify helper directly
            self.assertTrue(verify_stripe_signature(payload, f"t={ts},v1={sig}", secret))
            self.assertFalse(verify_stripe_signature(payload, f"t={ts},v1=deadbeef", secret))

            # Post valid webhook to HTTP server
            status, _, raw = self._req(
                "POST",
                "/api/webhooks/stripe",
                body=payload,
                headers={"Content-Type": "application/json", "Stripe-Signature": f"t={ts},v1={sig}"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["plan"], "agency")

            # Account is now upgraded to Agency!
            status, _, raw = self._req("GET", "/api/bootstrap")
            self.assertEqual(json.loads(raw)["account"]["plan"], "agency")

            # invoice.payment_failed with final failure (next_payment_attempt=None) downgrades to free
            fail_event = {
                "type": "invoice.payment_failed",
                "data": {"object": {"customer": "cus_test_999", "next_payment_attempt": None}},
            }
            fail_payload = json.dumps(fail_event).encode("utf-8")
            fail_sig = hmac.new(secret.encode(), f"{ts}.".encode() + fail_payload, hashlib.sha256).hexdigest()
            status, _, _ = self._req(
                "POST",
                "/api/webhooks/stripe",
                body=fail_payload,
                headers={"Content-Type": "application/json", "Stripe-Signature": f"t={ts},v1={fail_sig}"},
            )
            self.assertEqual(status, 200)
            status, _, raw = self._req("GET", "/api/bootstrap")
            self.assertEqual(json.loads(raw)["account"]["plan"], "free")

            # invoice.paid restores Pro plan using price ID mapping
            os.environ["STRIPE_PRICE_ID_PRO_MONTHLY"] = "price_test_pro_m"
            paid_event = {
                "type": "invoice.paid",
                "data": {
                    "object": {
                        "customer": "cus_test_999",
                        "subscription": "sub_test_999",
                        "lines": {"data": [{"price": {"id": "price_test_pro_m"}}]},
                    }
                },
            }
            paid_payload = json.dumps(paid_event).encode("utf-8")
            paid_sig = hmac.new(secret.encode(), f"{ts}.".encode() + paid_payload, hashlib.sha256).hexdigest()
            status, _, _ = self._req(
                "POST",
                "/api/webhooks/stripe",
                body=paid_payload,
                headers={"Content-Type": "application/json", "Stripe-Signature": f"t={ts},v1={paid_sig}"},
            )
            self.assertEqual(status, 200)
            status, _, raw = self._req("GET", "/api/bootstrap")
            self.assertEqual(json.loads(raw)["account"]["plan"], "pro")
        finally:
            os.environ.pop("STRIPE_WEBHOOK_SECRET", None)
            os.environ.pop("STRIPE_PRICE_ID_PRO_MONTHLY", None)


if __name__ == "__main__":
    unittest.main()
