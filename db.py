"""Dual-backend persistence layer (PostgreSQL via DATABASE_URL, or SQLite locally) + auth."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # Local dev without pip install falls back to stdlib SQLite
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]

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


def _database_url(db_path: Path | None = None) -> str:
    """Return Postgres DATABASE_URL unless a specific SQLite db_path override was passed (e.g. tests)."""
    if db_path is not None:
        return ""
    return os.environ.get("DATABASE_URL", "").strip()


def _use_postgres(db_path: Path | None = None) -> bool:
    url = _database_url(db_path)
    return bool(url and url.startswith(("postgres://", "postgresql://")))


def db_backend_status(db_path: Path | None = None) -> dict[str, Any]:
    if _use_postgres(db_path):
        return {"engine": "postgres", "persistent": True, "driver_available": psycopg is not None}
    target = db_path or DB_PATH
    is_custom_disk = bool(os.environ.get("SITEPULSE_DB_PATH", "").strip())
    return {
        "engine": "sqlite",
        "persistent": is_custom_disk,
        "path": str(target),
    }


def _connect(db_path: Path | None = None) -> tuple[Any, bool]:
    """Open either a Postgres or SQLite connection and return (conn, is_postgres)."""
    if _use_postgres(db_path):
        if psycopg is None:
            raise RuntimeError(
                "DATABASE_URL is set to PostgreSQL, but psycopg is not installed. Run: pip install -r requirements.txt"
            )
        url = _database_url(db_path)
        if url.startswith("postgres://"):
            url = "postgresql://" + url[len("postgres://") :]
        # prepare_threshold=None ensures compatibility with PgBouncer / Supabase / Neon transaction poolers
        conn = psycopg.connect(url, row_factory=dict_row, connect_timeout=10, prepare_threshold=None)
        return conn, True

    target = db_path or DB_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn, False


def _q(sql: str, is_pg: bool) -> str:
    """Convert SQLite '?' placeholders to psycopg '%s' placeholders when using Postgres."""
    return sql.replace("?", "%s") if is_pg else sql


def _fetchone(conn: Any, is_pg: bool, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
    cur = conn.execute(_q(sql, is_pg), params)
    row = cur.fetchone()
    return dict(row) if row is not None else None


def _fetchall(conn: Any, is_pg: bool, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    cur = conn.execute(_q(sql, is_pg), params)
    return [dict(r) for r in cur.fetchall()]


def _parse_json_field(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    return json.loads(val)


# ---------------- Password Hashing (stdlib scrypt) ----------------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
    except ValueError:
        return False
    candidate = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected))
    return hmac.compare_digest(candidate, expected)


# ---------------- Schema Initialization ----------------
def init_db(db_path: Path | None = None) -> None:
    conn, is_pg = _connect(db_path)
    try:
        if is_pg:
            statements = [
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    id TEXT PRIMARY KEY,
                    session_token TEXT UNIQUE NOT NULL,
                    email TEXT NOT NULL DEFAULT '',
                    password_hash TEXT NOT NULL DEFAULT '',
                    plan TEXT NOT NULL DEFAULT 'free',
                    billing_cycle TEXT NOT NULL DEFAULT 'monthly',
                    stripe_customer_id TEXT NOT NULL DEFAULT '',
                    stripe_subscription_id TEXT NOT NULL DEFAULT '',
                    agency_name TEXT NOT NULL DEFAULT '',
                    agency_tagline TEXT NOT NULL DEFAULT '',
                    created_at BIGINT NOT NULL,
                    updated_at BIGINT NOT NULL
                )
                """,
                "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS password_hash TEXT NOT NULL DEFAULT ''",
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_email_unique
                ON accounts (LOWER(email)) WHERE email <> ''
                """,
                """
                CREATE INDEX IF NOT EXISTS idx_accounts_stripe_customer
                ON accounts (stripe_customer_id) WHERE stripe_customer_id <> ''
                """,
                """
                CREATE TABLE IF NOT EXISTS audits (
                    id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    target_label TEXT NOT NULL,
                    target_url TEXT NOT NULL DEFAULT '',
                    source_type TEXT NOT NULL,
                    overall_score INTEGER NOT NULL,
                    grade TEXT NOT NULL,
                    scores_json JSONB NOT NULL,
                    metrics_json JSONB NOT NULL,
                    issues_json JSONB NOT NULL,
                    created_at BIGINT NOT NULL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS leads (
                    id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    email TEXT NOT NULL,
                    audited_target TEXT NOT NULL,
                    overall_score INTEGER NOT NULL,
                    est_monthly_loss INTEGER NOT NULL,
                    created_at BIGINT NOT NULL
                )
                """,
                """
                CREATE INDEX IF NOT EXISTS idx_audits_account_time
                ON audits (account_id, created_at DESC)
                """,
                """
                CREATE INDEX IF NOT EXISTS idx_leads_account_time
                ON leads (account_id, created_at DESC)
                """,
                """
                CREATE TABLE IF NOT EXISTS password_resets (
                    id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    token_hash TEXT UNIQUE NOT NULL,
                    expires_at BIGINT NOT NULL,
                    used_at BIGINT,
                    created_at BIGINT NOT NULL
                )
                """,
                """
                CREATE INDEX IF NOT EXISTS idx_password_resets_account
                ON password_resets (account_id, created_at DESC)
                """,
            ]
            for stmt in statements:
                conn.execute(stmt)
            conn.commit()
        else:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    id TEXT PRIMARY KEY,
                    session_token TEXT UNIQUE NOT NULL,
                    email TEXT DEFAULT '',
                    password_hash TEXT DEFAULT '',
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
                CREATE INDEX IF NOT EXISTS idx_accounts_stripe_customer
                    ON accounts(stripe_customer_id);

                CREATE TABLE IF NOT EXISTS password_resets (
                    id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used_at INTEGER,
                    created_at INTEGER NOT NULL,
                    FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_password_resets_account
                    ON password_resets(account_id, created_at DESC);
                """
            )
            # Safe migration for existing SQLite databases created before password_hash existed
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(accounts)").fetchall()}
            if "password_hash" not in cols:
                conn.execute("ALTER TABLE accounts ADD COLUMN password_hash TEXT DEFAULT ''")
            conn.commit()
    finally:
        conn.close()


def _is_admin_email(email: str) -> bool:
    clean = email.strip().lower()
    if not clean:
        return False
    raw = os.environ.get("ADMIN_EMAILS", "")
    admins = {item.strip().lower() for item in raw.split(",") if item.strip()}
    return clean in admins


def _hydrate_account(conn: Any, is_pg: bool, acct: dict[str, Any]) -> dict[str, Any]:
    thirty_days_ago = int(time.time()) - 30 * 86400
    usage_row = _fetchone(
        conn,
        is_pg,
        "SELECT COUNT(*) AS cnt FROM audits WHERE account_id = ? AND created_at >= ?",
        (acct["id"], thirty_days_ago),
    )
    lead_row = _fetchone(
        conn,
        is_pg,
        "SELECT COUNT(*) AS cnt FROM leads WHERE account_id = ?",
        (acct["id"],),
    )
    has_pw = bool(acct.get("password_hash"))
    plan_key = acct.get("plan", "free")
    if has_pw and _is_admin_email(acct.get("email", "")):
        plan_key = "agency"
        acct["plan"] = "agency"
    if plan_key not in PLAN_LIMITS:
        plan_key = "free"
    acct["limits"] = PLAN_LIMITS[plan_key]
    acct["audits_this_month"] = int(usage_row["cnt"]) if usage_row else 0
    acct["leads_count"] = int(lead_row["cnt"]) if lead_row else 0
    acct["has_password"] = has_pw
    return acct


def get_or_create_account(session_token: str | None, db_path: Path | None = None) -> dict[str, Any]:
    conn, is_pg = _connect(db_path)
    try:
        if session_token:
            row = _fetchone(conn, is_pg, "SELECT * FROM accounts WHERE session_token = ?", (session_token,))
            if row:
                return _hydrate_account(conn, is_pg, row)

        now = int(time.time())
        account_id = f"acct_{secrets.token_hex(8)}"
        token = secrets.token_urlsafe(24)
        conn.execute(
            _q(
                """
                INSERT INTO accounts (id, session_token, plan, billing_cycle, created_at, updated_at)
                VALUES (?, ?, 'free', 'monthly', ?, ?)
                """,
                is_pg,
            ),
            (account_id, token, now, now),
        )
        conn.commit()
        row = _fetchone(conn, is_pg, "SELECT * FROM accounts WHERE id = ?", (account_id,))
        assert row is not None
        return _hydrate_account(conn, is_pg, row)
    finally:
        conn.close()


def register_account(
    current_account_id: str,
    *,
    email: str,
    password: str,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Attach email + salted password to current guest workspace (preserving audits/plan) and rotate session token."""
    clean_email = email.strip().lower()[:180]
    pw_hash = hash_password(password)
    new_token = secrets.token_urlsafe(24)
    now = int(time.time())

    conn, is_pg = _connect(db_path)
    try:
        existing = _fetchone(
            conn,
            is_pg,
            "SELECT id, password_hash FROM accounts WHERE LOWER(email) = ? AND id <> ?",
            (clean_email, current_account_id),
        )
        if existing and existing.get("password_hash"):
            raise ValueError("An account with that email already exists. Please sign in instead.")

        current = _fetchone(conn, is_pg, "SELECT * FROM accounts WHERE id = ?", (current_account_id,))
        if current and not current.get("password_hash"):
            # Upgrade current anonymous workspace in-place so existing audits & Pro plan stay attached
            conn.execute(
                _q(
                    """
                    UPDATE accounts
                    SET email = ?, password_hash = ?, session_token = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    is_pg,
                ),
                (clean_email, pw_hash, new_token, now, current_account_id),
            )
            target_id = current_account_id
        else:
            target_id = f"acct_{secrets.token_hex(8)}"
            conn.execute(
                _q(
                    """
                    INSERT INTO accounts (id, session_token, email, password_hash, plan, billing_cycle, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'free', 'monthly', ?, ?)
                    """,
                    is_pg,
                ),
                (target_id, new_token, clean_email, pw_hash, now, now),
            )
        conn.commit()
        row = _fetchone(conn, is_pg, "SELECT * FROM accounts WHERE id = ?", (target_id,))
        assert row is not None
        return _hydrate_account(conn, is_pg, row)
    finally:
        conn.close()


def authenticate_account(email: str, password: str, db_path: Path | None = None) -> dict[str, Any] | None:
    """Verify email + password, rotate session_token, and return the hydrated account."""
    clean_email = email.strip().lower()[:180]
    conn, is_pg = _connect(db_path)
    try:
        row = _fetchone(
            conn,
            is_pg,
            "SELECT * FROM accounts WHERE LOWER(email) = ? AND password_hash <> '' ORDER BY updated_at DESC LIMIT 1",
            (clean_email,),
        )
        if not row or not verify_password(password, row.get("password_hash", "")):
            return None

        new_token = secrets.token_urlsafe(24)
        conn.execute(
            _q("UPDATE accounts SET session_token = ?, updated_at = ? WHERE id = ?", is_pg),
            (new_token, int(time.time()), row["id"]),
        )
        conn.commit()
        refreshed = _fetchone(conn, is_pg, "SELECT * FROM accounts WHERE id = ?", (row["id"],))
        return _hydrate_account(conn, is_pg, refreshed) if refreshed else None
    finally:
        conn.close()


def _hash_reset_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_password_reset_token(
    email: str,
    *,
    ttl_seconds: int = 1800,
    db_path: Path | None = None,
) -> tuple[str, dict[str, Any]] | None:
    """Create a single-use, 30-minute expiring password reset token for an existing email account."""
    clean_email = email.strip().lower()[:180]
    if not clean_email:
        return None
    conn, is_pg = _connect(db_path)
    try:
        acct = _fetchone(
            conn,
            is_pg,
            "SELECT * FROM accounts WHERE LOWER(email) = ? ORDER BY (CASE WHEN password_hash <> '' THEN 0 ELSE 1 END), updated_at DESC LIMIT 1",
            (clean_email,),
        )
        if not acct:
            return None
        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_reset_token(raw_token)
        now = int(time.time())
        reset_id = f"rst_{secrets.token_hex(8)}"
        conn.execute(
            _q(
                """
                INSERT INTO password_resets (id, account_id, token_hash, expires_at, used_at, created_at)
                VALUES (?, ?, ?, ?, NULL, ?)
                """,
                is_pg,
            ),
            (reset_id, acct["id"], token_hash, now + ttl_seconds, now),
        )
        conn.commit()
        return raw_token, _hydrate_account(conn, is_pg, acct)
    finally:
        conn.close()


def redeem_password_reset_token(
    raw_token: str,
    new_password: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Validate a single-use reset token, update password_hash, rotate session_token, and return the account."""
    token_str = (raw_token or "").strip()
    if not token_str:
        return None
    token_hash = _hash_reset_token(token_str)
    now = int(time.time())
    conn, is_pg = _connect(db_path)
    try:
        row = _fetchone(
            conn,
            is_pg,
            "SELECT * FROM password_resets WHERE token_hash = ? LIMIT 1",
            (token_hash,),
        )
        if not row or row.get("used_at") is not None or int(row["expires_at"]) < now:
            return None

        pw_hash = hash_password(new_password)
        new_session = secrets.token_urlsafe(24)
        conn.execute(
            _q("UPDATE password_resets SET used_at = ? WHERE id = ?", is_pg),
            (now, row["id"]),
        )
        conn.execute(
            _q(
                "UPDATE accounts SET password_hash = ?, session_token = ?, updated_at = ? WHERE id = ?",
                is_pg,
            ),
            (pw_hash, new_session, now, row["account_id"]),
        )
        conn.commit()
        acct = _fetchone(conn, is_pg, "SELECT * FROM accounts WHERE id = ?", (row["account_id"],))
        return _hydrate_account(conn, is_pg, acct) if acct else None
    finally:
        conn.close()


def admin_reset_password(
    email: str,
    new_password: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Directly reset an account's password (caller must verify ADMIN_RESET_KEY first)."""
    clean_email = email.strip().lower()[:180]
    now = int(time.time())
    conn, is_pg = _connect(db_path)
    try:
        acct = _fetchone(
            conn,
            is_pg,
            "SELECT * FROM accounts WHERE LOWER(email) = ? ORDER BY updated_at DESC LIMIT 1",
            (clean_email,),
        )
        pw_hash = hash_password(new_password)
        new_session = secrets.token_urlsafe(24)
        if acct:
            conn.execute(
                _q(
                    "UPDATE accounts SET password_hash = ?, session_token = ?, updated_at = ? WHERE id = ?",
                    is_pg,
                ),
                (pw_hash, new_session, now, acct["id"]),
            )
            target_id = acct["id"]
        else:
            target_id = f"acct_{secrets.token_hex(8)}"
            conn.execute(
                _q(
                    """
                    INSERT INTO accounts (id, session_token, email, password_hash, plan, billing_cycle, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'free', 'monthly', ?, ?)
                    """,
                    is_pg,
                ),
                (target_id, new_session, clean_email, pw_hash, now, now),
            )
        conn.commit()
        refreshed = _fetchone(conn, is_pg, "SELECT * FROM accounts WHERE id = ?", (target_id,))
        return _hydrate_account(conn, is_pg, refreshed) if refreshed else None
    finally:
        conn.close()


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
        values.append(email.strip().lower()[:180])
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

    conn, is_pg = _connect(db_path)
    try:
        conn.execute(_q(f"UPDATE accounts SET {', '.join(fields)} WHERE id = ?", is_pg), tuple(values))
        conn.commit()
        row = _fetchone(conn, is_pg, "SELECT * FROM accounts WHERE id = ?", (account_id,))
        return _hydrate_account(conn, is_pg, row) if row else None
    finally:
        conn.close()


def get_account_by_id(account_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    conn, is_pg = _connect(db_path)
    try:
        row = _fetchone(conn, is_pg, "SELECT * FROM accounts WHERE id = ?", (account_id,))
        return _hydrate_account(conn, is_pg, row) if row else None
    finally:
        conn.close()


def get_account_by_stripe_customer(stripe_customer_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    if not stripe_customer_id:
        return None
    conn, is_pg = _connect(db_path)
    try:
        row = _fetchone(
            conn,
            is_pg,
            "SELECT * FROM accounts WHERE stripe_customer_id = ? ORDER BY updated_at DESC LIMIT 1",
            (stripe_customer_id,),
        )
        return _hydrate_account(conn, is_pg, row) if row else None
    finally:
        conn.close()


def update_account_by_stripe_customer(
    stripe_customer_id: str,
    *,
    plan: str,
    stripe_subscription_id: str = "",
    db_path: Path | None = None,
) -> bool:
    conn, is_pg = _connect(db_path)
    try:
        cur = conn.execute(
            _q(
                """
                UPDATE accounts
                SET plan = ?, stripe_subscription_id = ?, updated_at = ?
                WHERE stripe_customer_id = ?
                """,
                is_pg,
            ),
            (plan, stripe_subscription_id, int(time.time()), stripe_customer_id),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def save_audit(account_id: str, result: dict[str, Any], db_path: Path | None = None) -> dict[str, Any]:
    audit_id = f"aud_{secrets.token_hex(6)}"
    now = int(time.time())
    conn, is_pg = _connect(db_path)
    try:
        conn.execute(
            _q(
                """
                INSERT INTO audits (
                    id, account_id, target_label, target_url, source_type,
                    overall_score, grade, scores_json, metrics_json, issues_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                is_pg,
            ),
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
    conn, is_pg = _connect(db_path)
    try:
        rows = _fetchall(
            conn,
            is_pg,
            """
            SELECT id, target_label, target_url, source_type, overall_score, grade,
                   scores_json, metrics_json, issues_json, created_at
            FROM audits
            WHERE account_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (account_id, limit),
        )
        results: list[dict[str, Any]] = []
        for r in rows:
            issues = _parse_json_field(r["issues_json"])
            results.append(
                {
                    "id": r["id"],
                    "target_label": r["target_label"],
                    "target_url": r["target_url"],
                    "source_type": r["source_type"],
                    "overall_score": r["overall_score"],
                    "grade": r["grade"],
                    "scores": _parse_json_field(r["scores_json"]),
                    "metrics": _parse_json_field(r["metrics_json"]),
                    "issue_count": len(issues),
                    "critical_count": sum(1 for i in issues if i.get("severity") == "critical"),
                    "created_at": r["created_at"],
                }
            )
        return results
    finally:
        conn.close()


def get_audit(account_id: str, audit_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    conn, is_pg = _connect(db_path)
    try:
        r = _fetchone(
            conn,
            is_pg,
            "SELECT * FROM audits WHERE id = ? AND account_id = ?",
            (audit_id, account_id),
        )
        if not r:
            return None
        return {
            "id": r["id"],
            "target_label": r["target_label"],
            "target_url": r["target_url"],
            "source_type": r["source_type"],
            "overall_score": r["overall_score"],
            "grade": r["grade"],
            "scores": _parse_json_field(r["scores_json"]),
            "metrics": _parse_json_field(r["metrics_json"]),
            "issues": _parse_json_field(r["issues_json"]),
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
    conn, is_pg = _connect(db_path)
    try:
        conn.execute(
            _q(
                """
                INSERT INTO leads (id, account_id, email, audited_target, overall_score, est_monthly_loss, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                is_pg,
            ),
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
    conn, is_pg = _connect(db_path)
    try:
        return _fetchall(
            conn,
            is_pg,
            """
            SELECT id, email, audited_target, overall_score, est_monthly_loss, created_at
            FROM leads
            WHERE account_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (account_id, limit),
        )
    finally:
        conn.close()
