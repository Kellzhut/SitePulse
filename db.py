"""SQLite persistence layer for SitePulse Micro-SaaS."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH = Path(os.environ.get("SITEPULSE_DB_PATH", str(DATA_DIR / "sitepulse.db")))

PLAN_LIMITS: dict[str, dict[str, Any]] = {
    "free": {
        "name": "Starter",
        "monthly_price": 0,
        "annual_price": 0,
        "monthly_audits": 3,
        "visible_issues": 3,
        "code_fixes": False,
        "export_reports": False,
        "competitor_compare": False,
        "white_label": False,
    },
    "pro": {
        "name": "Pro",
        "monthly_price": 29,
        "annual_price": 23,
        "monthly_audits": 999999,
        "visible_issues": 999999,
        "code_fixes": True,
        "export_reports": True,
        "competitor_compare": True,
        "white_label": False,
    },
    "agency": {
        "name": "Agency",
        "monthly_price": 79,
        "annual_price": 63,
        "monthly_audits": 999999,
        "visible_issues": 999999,
        "code_fixes": True,
        "export_reports": True,
        "competitor_compare": True,
        "white_label": True,
    },
}


def get_conn(db_path: Path | None = None) -> sqlite3.Connection:
    target = db_path or DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: Path | None = None) -> None:
    conn = get_conn(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                session_token TEXT UNIQUE NOT NULL,
                email TEXT DEFAULT '',
                plan TEXT NOT NULL DEFAULT 'free',
                billing_cycle TEXT NOT NULL DEFAULT 'monthly',
                stripe_customer_id TEXT DEFAULT '',
                stripe_subscription_id TEXT DEFAULT '',
                agency_name TEXT DEFAULT '',
                agency_tagline TEXT DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audits (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                target_label TEXT NOT NULL,
                target_url TEXT DEFAULT '',
                source_type TEXT NOT NULL,
                overall_score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                scores_json TEXT NOT NULL,
                metrics_json TEXT NOT NULL,
                issues_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS leads (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                email TEXT NOT NULL,
                audited_target TEXT NOT NULL,
                overall_score INTEGER NOT NULL,
                est_monthly_loss INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_audits_account_time
                ON audits(account_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_leads_account_time
                ON leads(account_id, created_at DESC);
            """
        )
        conn.commit()
    finally:
        conn.close()


def get_or_create_account(session_token: str | None, db_path: Path | None = None) -> dict[str, Any]:
    conn = get_conn(db_path)
    try:
        if session_token:
            row = conn.execute(
                "SELECT * FROM accounts WHERE session_token = ?", (session_token,)
            ).fetchone()
            if row:
                return _hydrate_account(conn, dict(row))

        now = int(time.time())
        account_id = f"acct_{secrets.token_hex(8)}"
        token = secrets.token_urlsafe(24)
        conn.execute(
            """
            INSERT INTO accounts (id, session_token, plan, billing_cycle, created_at, updated_at)
            VALUES (?, ?, 'free', 'monthly', ?, ?)
            """,
            (account_id, token, now, now),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
        return _hydrate_account(conn, dict(row))
    finally:
        conn.close()


def _hydrate_account(conn: sqlite3.Connection, acct: dict[str, Any]) -> dict[str, Any]:
    thirty_days_ago = int(time.time()) - 30 * 86400
    usage_row = conn.execute(
        "SELECT COUNT(*) AS cnt FROM audits WHERE account_id = ? AND created_at >= ?",
        (acct["id"], thirty_days_ago),
    ).fetchone()
    lead_row = conn.execute(
        "SELECT COUNT(*) AS cnt FROM leads WHERE account_id = ?",
        (acct["id"],),
    ).fetchone()
    plan_key = acct.get("plan", "free")
    if plan_key not in PLAN_LIMITS:
        plan_key = "free"
    limits = PLAN_LIMITS[plan_key]
    acct["limits"] = limits
    acct["audits_this_month"] = int(usage_row["cnt"]) if usage_row else 0
    acct["leads_count"] = int(lead_row["cnt"]) if lead_row else 0
    return acct


def update_account(
    account_id: str,
    *,
    email: str | None = None,
    plan: str | None = None,
    billing_cycle: str | None = None,
    stripe_customer_id: str | None = None,
    stripe_subscription_id: str | None = None,
    agency_name: str | None = None,
    agency_tagline: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    fields: list[str] = []
    values: list[Any] = []
    if email is not None:
        fields.append("email = ?")
        values.append(email.strip()[:180])
    if plan is not None and plan in PLAN_LIMITS:
        fields.append("plan = ?")
        values.append(plan)
    if billing_cycle is not None and billing_cycle in ("monthly", "annual"):
        fields.append("billing_cycle = ?")
        values.append(billing_cycle)
    if stripe_customer_id is not None:
        fields.append("stripe_customer_id = ?")
        values.append(stripe_customer_id)
    if stripe_subscription_id is not None:
        fields.append("stripe_subscription_id = ?")
        values.append(stripe_subscription_id)
    if agency_name is not None:
        fields.append("agency_name = ?")
        values.append(agency_name.strip()[:80])
    if agency_tagline is not None:
        fields.append("agency_tagline = ?")
        values.append(agency_tagline.strip()[:140])

    if not fields:
        return get_account_by_id(account_id, db_path)

    fields.append("updated_at = ?")
    values.append(int(time.time()))
    values.append(account_id)

    conn = get_conn(db_path)
    try:
        conn.execute(f"UPDATE accounts SET {', '.join(fields)} WHERE id = ?", values)
        conn.commit()
        row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
        return _hydrate_account(conn, dict(row)) if row else None
    finally:
        conn.close()


def get_account_by_id(account_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    conn = get_conn(db_path)
    try:
        row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
        return _hydrate_account(conn, dict(row)) if row else None
    finally:
        conn.close()


def update_account_by_stripe_customer(
    stripe_customer_id: str,
    *,
    plan: str,
    stripe_subscription_id: str = "",
    db_path: Path | None = None,
) -> bool:
    conn = get_conn(db_path)
    try:
        cur = conn.execute(
            """
            UPDATE accounts
            SET plan = ?, stripe_subscription_id = ?, updated_at = ?
            WHERE stripe_customer_id = ?
            """,
            (plan, stripe_subscription_id, int(time.time()), stripe_customer_id),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def save_audit(account_id: str, result: dict[str, Any], db_path: Path | None = None) -> dict[str, Any]:
    audit_id = f"aud_{secrets.token_hex(6)}"
    now = int(time.time())
    conn = get_conn(db_path)
    try:
        conn.execute(
            """
            INSERT INTO audits (
                id, account_id, target_label, target_url, source_type,
                overall_score, grade, scores_json, metrics_json, issues_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                audit_id,
                account_id,
                result["target_label"],
                result.get("target_url", ""),
                result["source_type"],
                int(result["overall_score"]),
                result["grade"],
                json.dumps(result["scores"]),
                json.dumps(result["metrics"]),
                json.dumps(result["issues"]),
                now,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    saved = dict(result)
    saved["id"] = audit_id
    saved["created_at"] = now
    return saved


def list_audits(account_id: str, limit: int = 20, db_path: Path | None = None) -> list[dict[str, Any]]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, target_label, target_url, source_type, overall_score, grade,
                   scores_json, metrics_json, issues_json, created_at
            FROM audits
            WHERE account_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (account_id, limit),
        ).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            issues = json.loads(r["issues_json"])
            results.append(
                {
                    "id": r["id"],
                    "target_label": r["target_label"],
                    "target_url": r["target_url"],
                    "source_type": r["source_type"],
                    "overall_score": r["overall_score"],
                    "grade": r["grade"],
                    "scores": json.loads(r["scores_json"]),
                    "metrics": json.loads(r["metrics_json"]),
                    "issue_count": len(issues),
                    "critical_count": sum(1 for i in issues if i.get("severity") == "critical"),
                    "created_at": r["created_at"],
                }
            )
        return results
    finally:
        conn.close()


def get_audit(account_id: str, audit_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    conn = get_conn(db_path)
    try:
        r = conn.execute(
            "SELECT * FROM audits WHERE id = ? AND account_id = ?",
            (audit_id, account_id),
        ).fetchone()
        if not r:
            return None
        return {
            "id": r["id"],
            "target_label": r["target_label"],
            "target_url": r["target_url"],
            "source_type": r["source_type"],
            "overall_score": r["overall_score"],
            "grade": r["grade"],
            "scores": json.loads(r["scores_json"]),
            "metrics": json.loads(r["metrics_json"]),
            "issues": json.loads(r["issues_json"]),
            "created_at": r["created_at"],
        }
    finally:
        conn.close()


def save_lead(
    account_id: str,
    email: str,
    audited_target: str,
    overall_score: int,
    est_monthly_loss: int,
    db_path: Path | None = None,
) -> dict[str, Any]:
    lead_id = f"lead_{secrets.token_hex(6)}"
    now = int(time.time())
    conn = get_conn(db_path)
    try:
        conn.execute(
            """
            INSERT INTO leads (id, account_id, email, audited_target, overall_score, est_monthly_loss, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (lead_id, account_id, email.strip()[:180], audited_target[:200], overall_score, est_monthly_loss, now),
        )
        conn.commit()
    finally:
        conn.close()
    return {
        "id": lead_id,
        "email": email.strip()[:180],
        "audited_target": audited_target[:200],
        "overall_score": overall_score,
        "est_monthly_loss": est_monthly_loss,
        "created_at": now,
    }


def list_leads(account_id: str, limit: int = 50, db_path: Path | None = None) -> list[dict[str, Any]]:
    conn = get_conn(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, email, audited_target, overall_score, est_monthly_loss, created_at
            FROM leads
            WHERE account_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (account_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
