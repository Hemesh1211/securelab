"""Reusable defensive security utilities for SecureLab."""

from __future__ import annotations

import hmac
import re
import secrets
from typing import Any
from urllib.parse import urlparse

from flask import Response, current_app, g, session
from markupsafe import escape

COMMON_WEAK_PASSWORDS = {
    "password",
    "password123",
    "123456",
    "12345678",
    "qwerty",
    "admin",
    "admin123",
    "letmein",
    "welcome",
    "changeme",
    "securelab",
}

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,24}$")

DEFAULT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def build_csp_header(nonce: str | None = None) -> str:
    """Build a strict CSP with zero 'unsafe-inline', optionally binding a per-request nonce."""
    style_directive = f"style-src 'self' 'nonce-{nonce}'" if nonce else "style-src 'self'"
    script_directive = f"script-src 'self' 'nonce-{nonce}'" if nonce else "script-src 'self'"
    return (
        "default-src 'self'; "
        f"{script_directive}; "
        f"{style_directive}; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )


HARDENED_HEADERS: dict[str, str] = {
    "Content-Security-Policy": DEFAULT_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

HEADER_SPECS: list[dict[str, Any]] = [
    {
        "name": "Content-Security-Policy",
        "weight": 25,
        "recommended": DEFAULT_CSP,
        "purpose": "Restricts allowed script, style, image, frame, and connection sources to block XSS and clickjacking.",
        "cwe": "CWE-79 / CWE-693",
        "severity_if_missing": "High",
    },
    {
        "name": "X-Content-Type-Options",
        "weight": 15,
        "recommended": "nosniff",
        "purpose": "Prevents browsers from MIME-sniffing responses into executable script or stylesheet types.",
        "cwe": "CWE-16",
        "severity_if_missing": "Medium",
    },
    {
        "name": "X-Frame-Options",
        "weight": 15,
        "recommended": "DENY",
        "purpose": "Blocks legacy browsers from embedding the application inside an attacker-controlled iframe.",
        "cwe": "CWE-1021",
        "severity_if_missing": "Medium",
    },
    {
        "name": "Referrer-Policy",
        "weight": 10,
        "recommended": "strict-origin-when-cross-origin",
        "purpose": "Prevents sensitive URL paths and query parameters from leaking to third-party origins.",
        "cwe": "CWE-200",
        "severity_if_missing": "Low",
    },
    {
        "name": "Permissions-Policy",
        "weight": 10,
        "recommended": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        "purpose": "Disables powerful browser APIs that the application does not require.",
        "cwe": "CWE-693",
        "severity_if_missing": "Low",
    },
    {
        "name": "Cross-Origin-Opener-Policy",
        "weight": 10,
        "recommended": "same-origin",
        "purpose": "Isolates the browsing context group against cross-window side-channel attacks.",
        "cwe": "CWE-346",
        "severity_if_missing": "Low",
    },
    {
        "name": "Cross-Origin-Resource-Policy",
        "weight": 5,
        "recommended": "same-origin",
        "purpose": "Prevents other origins from reading responses via cross-origin subresource embeds.",
        "cwe": "CWE-346",
        "severity_if_missing": "Low",
    },
    {
        "name": "Cache-Control",
        "weight": 10,
        "recommended": "no-store",
        "purpose": "Ensures sensitive API responses and authenticated pages are not cached by shared proxies.",
        "cwe": "CWE-525",
        "severity_if_missing": "Medium",
    },
]


def get_csrf_token() -> str:
    """Return a session-bound CSRF token generated via CSPRNG."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def verify_csrf_token(submitted: str | None) -> bool:
    """Validate CSRF token in constant time."""
    expected = session.get("_csrf_token")
    if not expected or not submitted:
        return False
    return hmac.compare_digest(str(expected), str(submitted))


def apply_security_headers(response: Response) -> Response:
    """Attach hardened response headers unless a specific educational probe opts out."""
    if getattr(g, "skip_default_security_headers", False):
        return response
    if not current_app.config.get("SECURITY_HEADERS_ENABLED", True):
        return response

    nonce = getattr(g, "csp_nonce", None)
    for header, value in HARDENED_HEADERS.items():
        if header == "Content-Security-Policy":
            response.headers.setdefault(header, build_csp_header(nonce))
        else:
            response.headers.setdefault(header, value)

    if current_app.config.get("ENABLE_HSTS", False):
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )

    # Prevent caching on API responses and dynamic HTML pages containing session state
    if response.mimetype in {"application/json", "text/html"}:
        response.headers.setdefault("Cache-Control", "no-store")

    # Reduce server fingerprinting
    response.headers["Server"] = "SecureLab"
    return response


def validate_password_policy(password: str) -> dict[str, Any]:
    """Evaluate password strength against NIST-inspired & complexity rules."""
    checks = {
        "min_length_12": len(password) >= 12,
        "has_uppercase": any(ch.isupper() for ch in password),
        "has_lowercase": any(ch.islower() for ch in password),
        "has_digit": any(ch.isdigit() for ch in password),
        "has_symbol": any(not ch.isalnum() for ch in password),
        "not_common": password.strip().lower() not in COMMON_WEAK_PASSWORDS,
        "max_length_128": len(password) <= 128,
    }
    passed = all(checks.values())
    score = sum(1 for ok in checks.values() if ok)
    return {
        "passed": passed,
        "score": round((score / len(checks)) * 100),
        "checks": checks,
    }


def validate_profile_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Allowlist validation for user profile / comment submissions."""
    errors: dict[str, str] = {}
    cleaned: dict[str, Any] = {}

    username = str(payload.get("username", "")).strip()
    if not USERNAME_RE.fullmatch(username):
        errors["username"] = "Must be 3-32 characters containing only letters, numbers, '.', '_', or '-'."
    else:
        cleaned["username"] = username

    email = str(payload.get("email", "")).strip()
    if not EMAIL_RE.fullmatch(email):
        errors["email"] = "Must be a valid email address under 208 characters."
    else:
        cleaned["email"] = email.lower()

    website = str(payload.get("website", "")).strip()
    if website:
        parsed = urlparse(website)
        if parsed.scheme != "https" or not parsed.netloc or any(c.isspace() for c in website):
            errors["website"] = "Only well-formed https:// URLs are permitted (no javascript:, data:, or http://)."
        elif len(website) > 200:
            errors["website"] = "URL must be 200 characters or fewer."
        else:
            cleaned["website"] = website
    else:
        cleaned["website"] = ""

    raw_qty = payload.get("quantity", 1)
    try:
        qty = int(raw_qty)
        if isinstance(raw_qty, bool) or not (1 <= qty <= 100):
            raise ValueError("Out of bounds")
        cleaned["quantity"] = qty
    except (ValueError, TypeError):
        errors["quantity"] = "Must be a whole integer between 1 and 100."

    comment = str(payload.get("comment", "")).strip()
    if len(comment) > 280:
        errors["comment"] = "Comment must not exceed 280 characters."
    elif "\x00" in comment:
        errors["comment"] = "Null bytes are not allowed."
    else:
        cleaned["comment"] = comment
        cleaned["comment_html_escaped"] = str(escape(comment))

    return {"valid": len(errors) == 0, "errors": errors, "cleaned": cleaned}


def grade_from_score(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 88:
        return "A"
    if score >= 78:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def audit_headers(headers: dict[str, str]) -> dict[str, Any]:
    """Audit a header mapping and return weighted score, grade, and findings."""
    lowered = {k.lower(): v for k, v in headers.items()}
    total_score = 0
    findings: list[dict[str, Any]] = []

    for spec in HEADER_SPECS:
        key = spec["name"].lower()
        actual = lowered.get(key)
        present = bool(actual)
        quality = "missing"
        earned = 0

        if present:
            actual_str = str(actual)
            if spec["name"] == "Content-Security-Policy":
                weak_csp = "unsafe-eval" in actual_str or ("default-src *" in actual_str)
                if "default-src" in actual_str and not weak_csp:
                    quality = "strong"
                    earned = spec["weight"]
                else:
                    quality = "weak"
                    earned = spec["weight"] // 2
            elif spec["name"] == "Cache-Control":
                if "no-store" in actual_str.lower():
                    quality = "strong"
                    earned = spec["weight"]
                else:
                    quality = "weak"
                    earned = spec["weight"] // 2
            else:
                quality = "strong"
                earned = spec["weight"]

        total_score += earned
        findings.append(
            {
                "header": spec["name"],
                "present": present,
                "actual": actual or "(missing)",
                "recommended": spec["recommended"],
                "quality": quality,
                "earned": earned,
                "weight": spec["weight"],
                "purpose": spec["purpose"],
                "cwe": spec["cwe"],
                "severity": spec["severity_if_missing"] if quality != "strong" else "Pass",
            }
        )

    server_banner = lowered.get("server", "")
    server_leak = any(token in server_banner.lower() for token in ("werkzeug", "python/", "gunicorn/"))
    if server_leak:
        total_score = max(0, total_score - 5)

    return {
        "score": total_score,
        "grade": grade_from_score(total_score),
        "server_header": server_banner or "(hidden)",
        "server_version_exposed": server_leak,
        "findings": findings,
    }
