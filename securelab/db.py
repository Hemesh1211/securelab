"""SQLite storage, schema management, and deterministic lab seed data."""

from __future__ import annotations

import hashlib
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from flask import current_app, g
from werkzeug.security import generate_password_hash

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS lab_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('viewer', 'analyst', 'admin')),
    department TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    weak_demo_digest TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    classification TEXT NOT NULL CHECK(classification IN ('public', 'internal', 'confidential')),
    summary TEXT NOT NULL,
    content TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES lab_users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS catalog_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    price_cents INTEGER NOT NULL,
    stock_qty INTEGER NOT NULL,
    description TEXT NOT NULL,
    internal_cost_cents INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    succeeded INTEGER NOT NULL,
    mode TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lockout_state (
    username TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lab_sessions (
    token_hash TEXT PRIMARY KEY,
    token_prefix TEXT NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    mode TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    idle_timeout_seconds INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    rotated_from TEXT
);

CREATE TABLE IF NOT EXISTS lab_progress (
    lab_id TEXT PRIMARY KEY,
    explored_before INTEGER NOT NULL DEFAULT 0,
    verified_after INTEGER NOT NULL DEFAULT 0,
    quiz_passed INTEGER NOT NULL DEFAULT 0,
    quiz_score INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    completed INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS activity_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    lab_id TEXT,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS test_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    total INTEGER NOT NULL,
    passed INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    skipped INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    scope TEXT NOT NULL,
    results_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessment_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    overall_score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

# Synthetic educational passwords used strictly inside the isolated local sandbox.
SEED_USERS = [
    ("alice", "Alice Chen", "alice@securelab.local", "viewer", "Product", "Alice!Safe2026#"),
    ("bob", "Bob Nair", "bob@securelab.local", "analyst", "Security Ops", "Bob!Analyst99#"),
    ("admin", "Priya Rao", "admin@securelab.local", "admin", "Platform Security", "Admin!Vault77#"),
]

SEED_DOCUMENTS = [
    (
        "alice",
        "Q4 Roadmap Notes",
        "internal",
        "Draft release milestones for the customer portal.",
        "Focus on keyboard accessibility, audit trail exports, and input validation rollout.",
    ),
    (
        "alice",
        "Personal Onboarding Checklist",
        "confidential",
        "Alice's private onboarding notes and workstation setup checklist.",
        "Enable full-disk encryption, hardware MFA key, and local secret manager profile.",
    ),
    (
        "bob",
        "Incident Tabletop Exercise",
        "confidential",
        "Analyst-only timeline review from the tabletop simulation.",
        "Simulated alert triage completed in 14 minutes; recommend tightening session idle timeout.",
    ),
    (
        "bob",
        "API Rate-Limit Proposal",
        "internal",
        "Proposed sliding-window quotas for authentication endpoints.",
        "Cap unauthenticated login requests at 5 failures per account before progressive backoff.",
    ),
    (
        "admin",
        "Key Rotation Runbook",
        "confidential",
        "Restricted procedure for signing-key and database credential rotation.",
        "Rotate HMAC signing keys every 90 days using dual-key verification during rollover.",
    ),
    (
        "admin",
        "Public Security Disclosure Policy",
        "public",
        "How researchers can report security issues safely.",
        "Report suspected issues with minimal proof-of-concept steps; no testing against live users.",
    ),
]

SEED_CATALOG = [
    ("SL-101", "Hardware MFA Key", "Authentication", 5500, 42, "FIDO2/WebAuthn USB-C security key for phishing-resistant login.", 2800),
    ("SL-102", "TLS Cert Monitor", "Network", 12900, 18, "Automated certificate expiry alerting and cipher posture checks.", 4500),
    ("SL-103", "Secrets Vault CLI", "DevSecOps", 4900, 65, "Encrypted local environment secret injector with rotation hooks.", 1500),
    ("SL-104", "CSP Policy Studio", "Web Security", 7900, 30, "Browser-safe Content Security Policy builder and violation viewer.", 2600),
    ("SL-105", "SBOM Scanner Pro", "Supply Chain", 14900, 12, "Software bill-of-materials generator for Python and container images.", 6200),
    ("SL-106", "Query Lint Guard", "Database", 6900, 50, "Static analyzer flagging string-concatenated SQL statements in CI.", 2100),
    ("SL-107", "Header Audit Kit", "Web Security", 3900, 90, "Automated HTTP response header compliance verification toolkit.", 1100),
    ("SL-108", "RBAC Policy Engine", "Access Control", 15900, 15, "Deny-by-default role and attribute policy evaluator for APIs.", 7400),
]

LAB_IDS = [
    "auth-security",
    "access-control",
    "input-validation",
    "session-management",
    "sql-queries",
    "security-headers",
    "csrf-protection",
    "file-uploads",
]


def utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = _connect(Path(current_app.config["DATABASE_PATH"]))
    return g.db


def close_db(_exc: BaseException | None = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def seed_database(conn: sqlite3.Connection) -> None:
    """Seed database tables idempotently with realistic synthetic lab data."""
    now = utc_now_iso()
    conn.executescript(SCHEMA_SQL)
    conn.execute("BEGIN IMMEDIATE")

    try:
        user_count = conn.execute("SELECT COUNT(*) FROM lab_users").fetchone()[0]
        if user_count == 0:
            for username, display_name, email, role, department, demo_pw in SEED_USERS:
                # Hardened adaptive hash via Werkzeug (scrypt/pbkdf2)
                strong_hash = generate_password_hash(demo_pw)
                # Educational unsalted SHA-256 digest used ONLY to contrast weak vs strong storage in Lab 1
                weak_digest = hashlib.sha256(demo_pw.encode("utf-8")).hexdigest()
                conn.execute(
                    """
                    INSERT OR IGNORE INTO lab_users
                        (username, display_name, email, role, department, password_hash, weak_demo_digest, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (username, display_name, email, role, department, strong_hash, weak_digest, now),
                )

        doc_count = conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
        if doc_count == 0:
            owner_map = {
                row["username"]: row["id"]
                for row in conn.execute("SELECT id, username FROM lab_users").fetchall()
            }
            for owner_username, title, classification, summary, content in SEED_DOCUMENTS:
                conn.execute(
                    """
                    INSERT INTO documents (owner_id, title, classification, summary, content, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (owner_map[owner_username], title, classification, summary, content, now),
                )

        item_count = conn.execute("SELECT COUNT(*) FROM catalog_items").fetchone()[0]
        if item_count == 0:
            conn.executemany(
                """
                INSERT OR IGNORE INTO catalog_items
                    (sku, name, category, price_cents, stock_qty, description, internal_cost_cents)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                SEED_CATALOG,
            )

        for lab_id in LAB_IDS:
            conn.execute(
                """
                INSERT OR IGNORE INTO lab_progress
                    (lab_id, explored_before, verified_after, quiz_passed, quiz_score, attempts, completed, updated_at)
                VALUES (?, 0, 0, 0, 0, 0, 0, ?)
                """,
                (lab_id, now),
            )

        activity_count = conn.execute("SELECT COUNT(*) FROM activity_log").fetchone()[0]
        if activity_count == 0:
            conn.execute(
                """
                INSERT INTO activity_log (category, lab_id, title, detail, severity, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "system",
                    None,
                    "Isolated lab initialized",
                    "Local SQLite database seeded with 3 personas, 6 documents, 8 catalog items, and 6 security modules.",
                    "info",
                    now,
                ),
            )

        conn.commit()
    except Exception:
        conn.rollback()
        raise


def init_db(db_path: Path) -> None:
    conn = _connect(db_path)
    try:
        seed_database(conn)
    finally:
        conn.close()


def reset_lab_data(db_path: Path) -> None:
    """Wipe sandbox tables and restore deterministic seed state."""
    conn = _connect(db_path)
    try:
        conn.executescript(
            """
            PRAGMA foreign_keys = OFF;
            DELETE FROM activity_log;
            DELETE FROM assessment_reports;
            DELETE FROM test_runs;
            DELETE FROM lab_progress;
            DELETE FROM lab_sessions;
            DELETE FROM lockout_state;
            DELETE FROM auth_attempts;
            DELETE FROM catalog_items;
            DELETE FROM documents;
            DELETE FROM lab_users;
            DELETE FROM sqlite_sequence;
            PRAGMA foreign_keys = ON;
            """
        )
        seed_database(conn)
    finally:
        conn.close()


def log_activity(
    conn: sqlite3.Connection,
    category: str,
    lab_id: str | None,
    title: str,
    detail: str,
    *,
    severity: str = "info",
) -> None:
    conn.execute(
        """
        INSERT INTO activity_log (category, lab_id, title, detail, severity, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (category, lab_id, title, detail, severity, utc_now_iso()),
    )


def update_lab_progress(
    conn: sqlite3.Connection,
    lab_id: str,
    *,
    explored_before: bool | None = None,
    verified_after: bool | None = None,
    quiz_passed: bool | None = None,
    quiz_score: int | None = None,
    increment_attempt: bool = False,
) -> dict[str, Any]:
    if lab_id not in LAB_IDS:
        raise ValueError(f"Unknown lab_id: {lab_id}")

    row = conn.execute("SELECT * FROM lab_progress WHERE lab_id = ?", (lab_id,)).fetchone()
    if row is None:
        now = utc_now_iso()
        conn.execute(
            "INSERT INTO lab_progress (lab_id, updated_at) VALUES (?, ?)",
            (lab_id, now),
        )
        row = conn.execute("SELECT * FROM lab_progress WHERE lab_id = ?", (lab_id,)).fetchone()

    new_before = int(row["explored_before"] or (1 if explored_before else 0))
    new_after = int(row["verified_after"] or (1 if verified_after else 0))
    new_quiz_passed = int(row["quiz_passed"] or (1 if quiz_passed else 0))
    new_quiz_score = max(int(row["quiz_score"]), int(quiz_score)) if quiz_score is not None else int(row["quiz_score"])
    new_attempts = int(row["attempts"]) + (1 if increment_attempt else 0)
    new_completed = 1 if (new_before and new_after and new_quiz_passed) else 0
    now = utc_now_iso()

    conn.execute(
        """
        UPDATE lab_progress
        SET explored_before = ?,
            verified_after = ?,
            quiz_passed = ?,
            quiz_score = ?,
            attempts = ?,
            completed = ?,
            updated_at = ?
        WHERE lab_id = ?
        """,
        (new_before, new_after, new_quiz_passed, new_quiz_score, new_attempts, new_completed, now, lab_id),
    )
    conn.commit()
    updated = conn.execute("SELECT * FROM lab_progress WHERE lab_id = ?", (lab_id,)).fetchone()
    return dict(updated)
