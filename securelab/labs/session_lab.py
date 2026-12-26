"""Lab 4: Secure Session Management — entropy, rotation, expiry, revocation, and cookie flags."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from ..db import log_activity, utc_now_iso

IDLE_TIMEOUT_SECONDS = 900      # 15 minutes
ABSOLUTE_TTL_SECONDS = 28800    # 8 hours

COOKIE_ATTRIBUTE_COMPARISON = [
    {
        "attribute": "Entropy / Generation",
        "before": "sid-alice-1234 (predictable)",
        "after": "secrets.token_urlsafe(32) (256-bit CSPRNG)",
        "mitigates": "Session guessing / brute force",
    },
    {
        "attribute": "Server Storage",
        "before": "Raw token stored in plaintext",
        "after": "SHA-256 hash stored in SQLite table",
        "mitigates": "Token hijack if DB backup leaks",
    },
    {
        "attribute": "HttpOnly Flag",
        "before": "False (readable by document.cookie)",
        "after": "True (blocked from JavaScript)",
        "mitigates": "Session theft via XSS",
    },
    {
        "attribute": "SameSite Attribute",
        "before": "None / omitted",
        "after": "Lax (blocks cross-site POST cookies)",
        "mitigates": "Cross-Site Request Forgery (CSRF)",
    },
    {
        "attribute": "Secure Attribute",
        "before": "False",
        "after": "True when served over HTTPS",
        "mitigates": "Cleartext cookie interception",
    },
    {
        "attribute": "Login Rotation",
        "before": "Reuses pre-auth session ID",
        "after": "Revokes old ID & mints fresh token",
        "mitigates": "Session fixation (CWE-384)",
    },
    {
        "attribute": "Logout Behavior",
        "before": "Deletes client cookie only",
        "after": "Marks server-side session revoked=1",
        "mitigates": "Replay of stolen logged-out token",
    },
]


def _now() -> datetime:
    return datetime.now(UTC)


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def get_session_overview(db: sqlite3.Connection) -> dict[str, Any]:
    rows = db.execute(
        """
        SELECT token_prefix, username, role, mode, created_at, last_seen_at,
               expires_at, idle_timeout_seconds, revoked, rotated_from
        FROM lab_sessions ORDER BY created_at DESC LIMIT 12
        """
    ).fetchall()
    return {
        "sessions": [dict(r) for r in rows],
        "attribute_comparison": COOKIE_ATTRIBUTE_COMPARISON,
        "policy": {
            "idle_timeout_seconds": IDLE_TIMEOUT_SECONDS,
            "absolute_ttl_seconds": ABSOLUTE_TTL_SECONDS,
        },
    }


def _insert_session(
    db: sqlite3.Connection,
    raw_token: str,
    username: str,
    role: str,
    mode: str,
    rotated_from: str | None = None,
    idle_timeout: int = IDLE_TIMEOUT_SECONDS,
    ttl_seconds: int = ABSOLUTE_TTL_SECONDS,
) -> dict[str, Any]:
    now = _now().replace(microsecond=0)
    expires = now + timedelta(seconds=ttl_seconds)
    token_hash = _hash_token(raw_token)
    prefix = raw_token[:10] + "..."
    csrf_token = secrets.token_urlsafe(24)

    db.execute(
        """
        INSERT OR REPLACE INTO lab_sessions
            (token_hash, token_prefix, username, role, mode, csrf_token,
             created_at, last_seen_at, expires_at, idle_timeout_seconds, revoked, rotated_from)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (
            token_hash,
            prefix,
            username,
            role,
            mode,
            csrf_token,
            now.isoformat(),
            now.isoformat(),
            expires.isoformat(),
            idle_timeout,
            rotated_from,
        ),
    )
    db.commit()
    return {
        "raw_token": raw_token,
        "token_prefix": prefix,
        "token_hash_preview": token_hash[:16] + "...",
        "username": username,
        "role": role,
        "mode": mode,
        "csrf_token": csrf_token,
        "expires_at": expires.isoformat(),
        "idle_timeout_seconds": idle_timeout,
        "cookie_header": (
            f"session={raw_token}; Path=/"
            if mode == "before"
            else f"securelab_sid={raw_token}; Path=/; HttpOnly; SameSite=Lax; Secure"
        ),
    }


def issue_preauth_session(db: sqlite3.Connection, mode: str) -> dict[str, Any]:
    raw = (
        "sid-guest-1001"
        if mode == "before"
        else secrets.token_urlsafe(32)
    )
    info = _insert_session(db, raw, "anonymous", "viewer", mode)
    return {"action": "preauth_created", "session": info}


def login_with_session(
    db: sqlite3.Connection,
    username: str,
    mode: str,
    existing_token: str | None = None,
) -> dict[str, Any]:
    user_row = db.execute(
        "SELECT username, role FROM lab_users WHERE username = ?",
        (username.strip().lower(),),
    ).fetchone()
    if not user_row:
        return {"ok": False, "error": "Choose a valid demo user: alice, bob, or admin."}

    if mode == "before":
        reused = existing_token or f"sid-{user_row['username']}-1234"
        info = _insert_session(
            db, reused, user_row["username"], user_row["role"], "before",
            rotated_from=None, idle_timeout=86400 * 30, ttl_seconds=86400 * 30,
        )
        log_activity(
            db, "lab", "session-management",
            "Observed session fixation risk",
            f"Vulnerable mode reused pre-auth token for {user_row['username']}.",
            severity="warning",
        )
        db.commit()
        return {
            "ok": True,
            "action": "login_without_rotation",
            "rotated": False,
            "fixation_vulnerable": bool(existing_token),
            "old_token_still_valid": bool(existing_token),
            "session": info,
            "message": "Vulnerable login kept the existing token ID active after authentication.",
        }

    # Hardened mode: revoke pre-auth token and issue a fresh 256-bit token
    rotated_from = None
    if existing_token:
        old_hash = _hash_token(existing_token)
        rotated_from = existing_token[:10] + "..."
        db.execute("UPDATE lab_sessions SET revoked = 1 WHERE token_hash = ?", (old_hash,))
        db.commit()

    fresh_token = secrets.token_urlsafe(32)
    info = _insert_session(
        db, fresh_token, user_row["username"], user_row["role"], "after",
        rotated_from=rotated_from,
        idle_timeout=IDLE_TIMEOUT_SECONDS,
        ttl_seconds=ABSOLUTE_TTL_SECONDS,
    )
    log_activity(
        db, "lab", "session-management",
        "Verified session ID rotation",
        f"Pre-auth token revoked and fresh CSPRNG session issued for {user_row['username']}.",
        severity="success",
    )
    db.commit()
    return {
        "ok": True,
        "action": "login_rotated",
        "rotated": True,
        "fixation_vulnerable": False,
        "old_token_still_valid": False,
        "session": info,
        "message": "Hardened login revoked the pre-auth token and issued a fresh 256-bit session ID.",
    }


def validate_session_token(
    db: sqlite3.Connection,
    raw_token: str,
    *,
    simulate_idle_minutes: int = 0,
    submitted_csrf: str | None = None,
    require_csrf: bool = False,
) -> tuple[dict[str, Any], int]:
    token_hash = _hash_token(raw_token)
    row = db.execute("SELECT * FROM lab_sessions WHERE token_hash = ?", (token_hash,)).fetchone()
    if not row:
        return {"valid": False, "reason": "Session token not found in server store."}, 401

    if row["revoked"]:
        return {
            "valid": False,
            "mode": row["mode"],
            "reason": "Session token was revoked server-side (rotation or logout).",
        }, 401

    now = _now()
    last_seen = datetime.fromisoformat(row["last_seen_at"])
    expires = datetime.fromisoformat(row["expires_at"])
    effective_idle = (now - last_seen).total_seconds() + (simulate_idle_minutes * 60)

    if now >= expires:
        return {"valid": False, "mode": row["mode"], "reason": "Absolute session TTL expired."}, 401

    if row["mode"] == "after" and effective_idle > int(row["idle_timeout_seconds"]):
        return {
            "valid": False,
            "mode": row["mode"],
            "reason": f"Idle timeout exceeded ({int(effective_idle)}s > {row['idle_timeout_seconds']}s).",
        }, 401

    if (
        require_csrf
        and row["mode"] == "after"
        and (not submitted_csrf or not hmac.compare_digest(row["csrf_token"], submitted_csrf))
    ):
        return {
            "valid": False,
            "mode": row["mode"],
            "reason": "CSRF token missing or invalid for state-changing request.",
        }, 403

    return {
        "valid": True,
        "mode": row["mode"],
        "username": row["username"],
        "role": row["role"],
        "token_prefix": row["token_prefix"],
        "reason": "Session accepted by server.",
    }, 200


def logout_session(db: sqlite3.Connection, raw_token: str, mode: str) -> dict[str, Any]:
    token_hash = _hash_token(raw_token)
    if mode == "before":
        return {
            "ok": True,
            "mode": "before",
            "server_revoked": False,
            "message": "Client cookie cleared, but the server-side record remains valid if replayed!",
        }

    db.execute("UPDATE lab_sessions SET revoked = 1, last_seen_at = ? WHERE token_hash = ?", (utc_now_iso(), token_hash))
    db.commit()
    return {
        "ok": True,
        "mode": "after",
        "server_revoked": True,
        "message": "Server-side session marked revoked=1. Replaying the old token now returns 401.",
    }
