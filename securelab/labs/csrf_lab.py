"""Lab 7: Cross-Site Request Forgery (CSRF) — origin checks, SameSite cookies, and synchronizer tokens."""

from __future__ import annotations

import hmac
import secrets
import sqlite3
from typing import Any

from ..db import log_activity

TRUSTED_ORIGINS = {
    "http://127.0.0.1:5000",
    "http://localhost:5000",
    "https://securelab.local",
}

SIMULATED_SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "evil-cross-site",
        "label": "Forged Cross-Site Form",
        "origin": "https://evil-promo.example",
        "sec_fetch_site": "cross-site",
        "samesite_sent": False,
        "include_token": False,
        "amount": 500,
        "recipient": "attacker-acct",
    },
    {
        "id": "evil-bad-token",
        "label": "Stolen Origin + Wrong Token",
        "origin": "https://evil-promo.example",
        "sec_fetch_site": "cross-site",
        "samesite_sent": True,
        "include_token": "wrong",
        "amount": 250,
        "recipient": "attacker-acct",
    },
    {
        "id": "legit-same-origin",
        "label": "Legitimate App Transfer",
        "origin": "http://127.0.0.1:5000",
        "sec_fetch_site": "same-origin",
        "samesite_sent": True,
        "include_token": True,
        "amount": 40,
        "recipient": "study-group",
    },
]


def get_csrf_overview(session_token_value: str) -> dict[str, Any]:
    return {
        "scenarios": SIMULATED_SCENARIOS,
        "trusted_origins": sorted(TRUSTED_ORIGINS),
        "demo_csrf_preview": session_token_value[:14] + "...",
    }


def simulate_transfer(
    db: sqlite3.Connection,
    *,
    expected_token: str,
    submitted_token: str | None,
    origin: str,
    sec_fetch_site: str,
    samesite_cookie_mode: str,
    amount: int,
    recipient: str,
    mode: str,
) -> tuple[dict[str, Any], int]:
    """Compare unprotected state-changing POST ('before') vs token+origin+SameSite defenses ('after')."""
    bounded_amount = max(1, min(int(amount), 10000))
    clean_recipient = str(recipient).strip()[:40] or "unknown"
    clean_origin = str(origin).strip()[:120]
    clean_fetch = str(sec_fetch_site).strip().lower()[:40]
    is_cross_site = clean_fetch == "cross-site" or (clean_origin and clean_origin not in TRUSTED_ORIGINS)

    if mode == "before":
        log_activity(
            db,
            "lab",
            "csrf-protection",
            "Observed forged CSRF transfer",
            f"Vulnerable endpoint accepted ${bounded_amount} to '{clean_recipient}' from origin '{clean_origin}'.",
            severity="warning" if is_cross_site else "info",
        )
        db.commit()
        return {
            "ok": True,
            "mode": "before",
            "executed": True,
            "csrf_exploited": bool(is_cross_site),
            "checks": {
                "csrf_token_checked": False,
                "origin_checked": False,
                "samesite_cookie": "None (sent on cross-site POST)",
            },
            "message": (
                f"Vulnerable! Forged POST from '{clean_origin}' transferred ${bounded_amount} to '{clean_recipient}'."
                if is_cross_site
                else f"Transfer of ${bounded_amount} to '{clean_recipient}' succeeded, but without any CSRF defense."
            ),
        }, 200

    # Hardened ('after') mode: defense-in-depth (SameSite + Origin/Fetch Metadata + constant-time CSRF token)
    token_ok = bool(submitted_token) and hmac.compare_digest(expected_token, str(submitted_token))
    origin_ok = clean_origin in TRUSTED_ORIGINS
    fetch_ok = clean_fetch in {"same-origin", "same-site", ""}
    samesite_blocks = is_cross_site and samesite_cookie_mode.lower() in {"lax", "strict"}

    reasons = []
    if samesite_blocks:
        reasons.append(f"SameSite={samesite_cookie_mode} withheld the session cookie on a cross-site POST.")
    if not origin_ok:
        reasons.append(f"Origin '{clean_origin or '(empty)'}' is not on the trusted origin allowlist.")
    if not fetch_ok:
        reasons.append(f"Sec-Fetch-Site '{clean_fetch}' indicates a cross-site request.")
    if not token_ok:
        reasons.append("Missing or invalid synchronizer CSRF token (checked with hmac.compare_digest).")

    if reasons:
        log_activity(
            db,
            "lab",
            "csrf-protection",
            "Blocked CSRF transfer attempt",
            f"Hardened endpoint rejected ${bounded_amount} request from '{clean_origin}' ({len(reasons)} check(s) failed).",
            severity="success",
        )
        db.commit()
        return {
            "ok": False,
            "mode": "after",
            "executed": False,
            "csrf_exploited": False,
            "checks": {
                "csrf_token_checked": token_ok,
                "origin_checked": origin_ok,
                "fetch_metadata_ok": fetch_ok,
                "samesite_cookie": samesite_cookie_mode,
            },
            "reasons": reasons,
            "message": "403 Forbidden — Cross-Site Request Forgery defenses blocked this transfer.",
        }, 403

    log_activity(
        db,
        "lab",
        "csrf-protection",
        "Verified legitimate CSRF-protected transfer",
        f"Accepted ${bounded_amount} to '{clean_recipient}' after origin, Fetch Metadata, and token checks passed.",
        severity="success",
    )
    db.commit()
    return {
        "ok": True,
        "mode": "after",
        "executed": True,
        "csrf_exploited": False,
        "checks": {
            "csrf_token_checked": True,
            "origin_checked": True,
            "fetch_metadata_ok": True,
            "samesite_cookie": samesite_cookie_mode,
        },
        "message": f"Approved ${bounded_amount} transfer to '{clean_recipient}' — all CSRF defenses passed.",
    }, 200


def mint_demo_csrf_token() -> str:
    return secrets.token_urlsafe(24)
