"""Lab 3: Input Validation & Output Encoding — allowlists, URL schemes, and XSS defense."""

from __future__ import annotations

import sqlite3
from typing import Any

from markupsafe import escape

from ..db import log_activity
from ..security import validate_profile_payload

SAMPLE_PAYLOADS: list[dict[str, Any]] = [
    {
        "label": "Valid Profile",
        "description": "Clean benign input matching all allowlist rules.",
        "payload": {
            "username": "priya.sec",
            "email": "priya@securelab.local",
            "website": "https://owasp.org",
            "quantity": 3,
            "comment": "Reviewed the release checklist and enabled CSP headers.",
        },
    },
    {
        "label": "HTML / Script Tag",
        "description": "Demonstrates how missing output encoding exposes markup injection.",
        "payload": {
            "username": "demo_user",
            "email": "demo@securelab.local",
            "website": "https://example.com",
            "quantity": 1,
            "comment": '<img src=x onerror="alert(1)"> <b>Bold injected</b>',
        },
    },
    {
        "label": "Unsafe URI Scheme",
        "description": "Tests javascript: URL rejection via scheme allowlisting.",
        "payload": {
            "username": "tester01",
            "email": "tester@securelab.local",
            "website": "javascript:alert(document.domain)",
            "quantity": 2,
            "comment": "Attempting unsafe link scheme in profile website field.",
        },
    },
    {
        "label": "Bounds & Format Abuse",
        "description": "Negative quantity, malformed email, and invalid username characters.",
        "payload": {
            "username": "a; rm -rf /",
            "email": "not-an-email",
            "website": "http://insecure.example",
            "quantity": -50,
            "comment": "Testing server-side range and format validation rules.",
        },
    },
]


def evaluate_input(
    db: sqlite3.Connection, payload: dict[str, Any], mode: str
) -> tuple[dict[str, Any], int]:
    """Compare permissive unvalidated handling ('before') vs strict validation + encoding ('after')."""
    if mode == "before":
        username = str(payload.get("username", ""))
        email = str(payload.get("email", ""))
        website = str(payload.get("website", ""))
        quantity = payload.get("quantity", "")
        comment = str(payload.get("comment", ""))

        issues = []
        if "<" in comment or ">" in comment or "<" in username:
            issues.append("Markup characters accepted and placed verbatim into HTML template (XSS risk).")
        if website.strip().lower().startswith(("javascript:", "data:", "vbscript:")):
            issues.append("Executable URI scheme accepted in website link.")
        if "@" not in email:
            issues.append("Malformed email address stored without format validation.")
        try:
            if int(quantity) < 1 or int(quantity) > 100:
                issues.append("Out-of-bounds quantity accepted (business logic flaw).")
        except (ValueError, TypeError):
            issues.append("Non-integer quantity accepted without type coercion check.")

        # Notice: We return the raw template string strictly as JSON text for EDUCATIONAL SOURCE INSPECTION.
        # The frontend renders it via textContent inside a code preview, NEVER via innerHTML!
        raw_html_source = f'<div class="comment"><strong>{username}</strong>: {comment}</div>'
        log_activity(
            db, "lab", "input-validation",
            "Tested unvalidated input flow",
            f"Permissive handler accepted input with {len(issues)} validation issue(s).",
            severity="warning" if issues else "info",
        )
        db.commit()
        return {
            "ok": True,
            "mode": "before",
            "accepted": True,
            "issues_detected": issues,
            "raw_html_source": raw_html_source,
            "stored_values": {
                "username": username,
                "email": email,
                "website": website,
                "quantity": quantity,
                "comment": comment,
            },
            "note": "Raw HTML shown as inert text source to avoid executing untrusted code inside SecureLab.",
        }, 200

    # Hardened ('after') mode
    result = validate_profile_payload(payload)
    if not result["valid"]:
        log_activity(
            db, "lab", "input-validation",
            "Rejected malformed input",
            f"Allowlist validator blocked {len(result['errors'])} invalid field(s): {', '.join(result['errors'].keys())}.",
            severity="success",
        )
        db.commit()
        return {
            "ok": False,
            "mode": "after",
            "accepted": False,
            "errors": result["errors"],
            "note": "Server rejected input before storage because one or more allowlist rules failed.",
        }, 400

    cleaned = result["cleaned"]
    escaped_user = str(escape(cleaned["username"]))
    escaped_comment = str(escape(cleaned["comment"]))
    encoded_html_source = f'<div class="comment"><strong>{escaped_user}</strong>: {escaped_comment}</div>'

    log_activity(
        db, "lab", "input-validation",
        "Validated and encoded input",
        f"Allowlist schema passed; markup escaped safely for '{cleaned['username']}'.",
        severity="success",
    )
    db.commit()
    return {
        "ok": True,
        "mode": "after",
        "accepted": True,
        "errors": {},
        "cleaned": cleaned,
        "encoded_html_source": encoded_html_source,
        "markup_escaped": escaped_comment != cleaned["comment"],
        "note": "Input passed strict allowlist checks and special characters were HTML-encoded.",
    }, 200
