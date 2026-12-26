"""Lab 1: Authentication Security — hashing, enumeration, lockout, and password policy."""

from __future__ import annotations

import hashlib
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from werkzeug.security import check_password_hash, generate_password_hash

from ..db import log_activity, utc_now_iso
from ..security import validate_password_policy

# Pre-computed dummy scrypt hash so nonexistent usernames still execute an adaptive hash check.
DUMMY_PASSWORD_HASH = generate_password_hash("securelab-timing-equalizer-value-do-not-use")
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 120


def _now() -> datetime:
    return datetime.now(UTC)


def get_auth_status(db: sqlite3.Connection) -> dict[str, Any]:
    users = db.execute(
        """
        SELECT username, display_name, role, substr(weak_demo_digest, 1, 16) || '...' AS weak_preview,
               substr(password_hash, 1, 24) || '...' AS strong_preview
        FROM lab_users ORDER BY id
        """
    ).fetchall()
    lockouts = db.execute(
        "SELECT username, failed_count, locked_until, updated_at FROM lockout_state ORDER BY username"
    ).fetchall()
    attempts = db.execute(
        """
        SELECT username, succeeded, mode, reason, created_at
        FROM auth_attempts ORDER BY id DESC LIMIT 12
        """
    ).fetchall()
    return {
        "users": [dict(u) for u in users],
        "lockouts": [dict(l) for l in lockouts],
        "recent_attempts": [dict(a) for a in attempts],
        "policy": {
            "max_failed_attempts": MAX_FAILED_ATTEMPTS,
            "lockout_seconds": LOCKOUT_SECONDS,
            "min_password_length": 12,
        },
        "demo_credentials": [
            {"username": "alice", "hint": "Alice!Safe2026# (viewer)"},
            {"username": "bob", "hint": "Bob!Analyst99# (analyst)"},
        ],
    }


def _is_locked(db: sqlite3.Connection, username: str) -> tuple[bool, int]:
    row = db.execute(
        "SELECT failed_count, locked_until FROM lockout_state WHERE username = ?",
        (username,),
    ).fetchone()
    if not row or not row["locked_until"]:
        return False, 0
    locked_until = datetime.fromisoformat(row["locked_until"])
    remaining = int((locked_until - _now()).total_seconds())
    if remaining > 0:
        return True, remaining
    # Expired lockout window resets counter cleanly
    db.execute(
        "UPDATE lockout_state SET failed_count = 0, locked_until = NULL, updated_at = ? WHERE username = ?",
        (utc_now_iso(), username),
    )
    db.commit()
    return False, 0


def _record_failure(db: sqlite3.Connection, username: str) -> tuple[int, str | None]:
    now_str = utc_now_iso()
    row = db.execute(
        "SELECT failed_count FROM lockout_state WHERE username = ?", (username,)
    ).fetchone()
    failed_count = (int(row["failed_count"]) if row else 0) + 1
    locked_until = None
    if failed_count >= MAX_FAILED_ATTEMPTS:
        locked_until = (_now() + timedelta(seconds=LOCKOUT_SECONDS)).replace(microsecond=0).isoformat()
    db.execute(
        """
        INSERT INTO lockout_state (username, failed_count, locked_until, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
            failed_count = excluded.failed_count,
            locked_until = excluded.locked_until,
            updated_at = excluded.updated_at
        """,
        (username, failed_count, locked_until, now_str),
    )
    db.commit()
    return failed_count, locked_until


def _reset_failures(db: sqlite3.Connection, username: str) -> None:
    db.execute(
        """
        INSERT INTO lockout_state (username, failed_count, locked_until, updated_at)
        VALUES (?, 0, NULL, ?)
        ON CONFLICT(username) DO UPDATE SET
            failed_count = 0,
            locked_until = NULL,
            updated_at = excluded.updated_at
        """,
        (username, utc_now_iso()),
    )
    db.commit()


def _log_attempt(db: sqlite3.Connection, username: str, succeeded: bool, mode: str, reason: str) -> None:
    db.execute(
        """
        INSERT INTO auth_attempts (username, succeeded, mode, reason, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (username[:64], 1 if succeeded else 0, mode, reason, utc_now_iso()),
    )
    db.commit()


def simulate_login(
    db: sqlite3.Connection, username: str, password: str, mode: str
) -> tuple[dict[str, Any], int]:
    """Run an educational login attempt in either vulnerable ('before') or hardened ('after') mode."""
    normalized_user = username.strip().lower()[:64]
    if not normalized_user or not password:
        return {"ok": False, "error": "Username and password are required.", "mode": mode}, 400

    start = time.perf_counter()

    if mode == "before":
        user = db.execute(
            "SELECT username, role, weak_demo_digest FROM lab_users WHERE username = ?",
            (normalized_user,),
        ).fetchone()
        if not user:
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            _log_attempt(db, normalized_user, False, "before", "unknown_user_disclosed")
            return {
                "ok": False,
                "mode": "before",
                "status": "vulnerable_failure",
                "message": f"Username '{normalized_user}' does not exist.",
                "leaks_account_existence": True,
                "hash_algorithm": "unsalted-sha256 (fast, insecure)",
                "lockout_enforced": False,
                "elapsed_ms": elapsed_ms,
                "findings": [
                    "Error message confirms the username is not registered (user enumeration).",
                    "Fast unsalted SHA-256 comparison allows rapid offline cracking.",
                    "No failed-attempt counter or lockout throttling applied.",
                ],
            }, 404

        candidate = hashlib.sha256(password.encode("utf-8")).hexdigest()
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        if candidate == user["weak_demo_digest"]:
            _log_attempt(db, normalized_user, True, "before", "weak_hash_match")
            log_activity(
                db, "lab", "auth-security",
                "Explored weak authentication flow",
                f"Observed unsalted SHA-256 login simulation for {normalized_user}.",
                severity="warning",
            )
            db.commit()
            return {
                "ok": True,
                "mode": "before",
                "status": "authenticated_weak",
                "user": user["username"],
                "role": user["role"],
                "message": "Authenticated using fast unsalted SHA-256 demo digest.",
                "leaks_account_existence": True,
                "hash_algorithm": "unsalted-sha256 (fast, insecure)",
                "lockout_enforced": False,
                "elapsed_ms": elapsed_ms,
                "findings": [
                    "Password verified via unsalted SHA-256 with non-constant equality.",
                    "No rate limit or lockout check protected this account.",
                ],
            }, 200

        _log_attempt(db, normalized_user, False, "before", "wrong_password_disclosed")
        return {
            "ok": False,
            "mode": "before",
            "status": "vulnerable_failure",
            "message": f"Incorrect password for existing account '{normalized_user}'.",
            "leaks_account_existence": True,
            "hash_algorithm": "unsalted-sha256 (fast, insecure)",
            "lockout_enforced": False,
            "elapsed_ms": elapsed_ms,
            "findings": [
                "Error explicitly confirms the account exists (user enumeration).",
                "Attackers can continue guessing without throttling or lockout.",
            ],
        }, 401

    # Hardened ('after') mode
    locked, remaining = _is_locked(db, normalized_user)
    if locked:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        _log_attempt(db, normalized_user, False, "after", "account_locked")
        return {
            "ok": False,
            "mode": "after",
            "status": "locked_out",
            "message": "Too many failed attempts. Please try again later.",
            "retry_after_seconds": remaining,
            "leaks_account_existence": False,
            "hash_algorithm": "scrypt (salted adaptive)",
            "lockout_enforced": True,
            "elapsed_ms": elapsed_ms,
            "findings": [
                f"Account throttled for {remaining}s after {MAX_FAILED_ATTEMPTS} consecutive failures.",
                "Uniform response avoids revealing account status details.",
            ],
        }, 429

    user = db.execute(
        "SELECT username, role, password_hash FROM lab_users WHERE username = ?",
        (normalized_user,),
    ).fetchone()
    # Always execute an adaptive password hash verification to reduce timing differences.
    stored_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
    password_ok = check_password_hash(stored_hash, password)
    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    if not user or not password_ok:
        failed_count, locked_until = _record_failure(db, normalized_user)
        _log_attempt(db, normalized_user, False, "after", "invalid_credentials")
        remaining_tries = max(0, MAX_FAILED_ATTEMPTS - failed_count)
        return {
            "ok": False,
            "mode": "after",
            "status": "rejected_uniform",
            "message": "Invalid credentials.",
            "failed_count": failed_count,
            "remaining_attempts": remaining_tries,
            "locked_until": locked_until,
            "leaks_account_existence": False,
            "hash_algorithm": "scrypt (salted adaptive)",
            "lockout_enforced": True,
            "elapsed_ms": elapsed_ms,
            "findings": [
                "Generic error message hides whether the username exists.",
                "Adaptive salted hash check ran regardless of account existence.",
                f"Failure counter updated ({failed_count}/{MAX_FAILED_ATTEMPTS}).",
            ],
        }, 401

    _reset_failures(db, normalized_user)
    _log_attempt(db, normalized_user, True, "after", "authenticated_hardened")
    log_activity(
        db, "lab", "auth-security",
        "Verified hardened authentication",
        f"Verified adaptive hash, uniform errors, and lockout tracking for {normalized_user}.",
        severity="success",
    )
    db.commit()
    return {
        "ok": True,
        "mode": "after",
        "status": "authenticated_hardened",
        "user": user["username"],
        "role": user["role"],
        "message": "Authenticated with salted adaptive hashing and lockout protection.",
        "leaks_account_existence": False,
        "hash_algorithm": "scrypt (salted adaptive)",
        "lockout_enforced": True,
        "elapsed_ms": elapsed_ms,
        "findings": [
            "Verified with per-user salted scrypt hash in constant time.",
            "Failed-attempt counter reset on successful login.",
        ],
    }, 200


def evaluate_password(password: str) -> dict[str, Any]:
    return validate_password_policy(password)


def reset_lockouts(db: sqlite3.Connection) -> None:
    db.execute("DELETE FROM lockout_state")
    db.commit()
