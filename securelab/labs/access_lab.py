"""Lab 2: Access-Control Design — IDOR, RBAC matrix, and privilege-escalation checks."""

from __future__ import annotations

import sqlite3
from typing import Any

from ..db import log_activity

ROLE_PERMISSIONS: dict[str, dict[str, bool]] = {
    "viewer": {
        "read_public_docs": True,
        "read_own_docs": True,
        "read_others_docs": False,
        "view_analyst_briefs": False,
        "rotate_signing_keys": False,
        "manage_users": False,
    },
    "analyst": {
        "read_public_docs": True,
        "read_own_docs": True,
        "read_others_docs": False,
        "view_analyst_briefs": True,
        "rotate_signing_keys": False,
        "manage_users": False,
    },
    "admin": {
        "read_public_docs": True,
        "read_own_docs": True,
        "read_others_docs": True,
        "view_analyst_briefs": True,
        "rotate_signing_keys": True,
        "manage_users": True,
    },
}


def get_actor(db: sqlite3.Connection, username: str) -> dict[str, Any] | None:
    row = db.execute(
        "SELECT id, username, display_name, role, department FROM lab_users WHERE username = ?",
        (username.strip().lower(),),
    ).fetchone()
    return dict(row) if row else None


def can_read_document(actor: dict[str, Any], doc: dict[str, Any]) -> tuple[bool, str]:
    """Deny-by-default authorization rule for document reads."""
    if actor["role"] == "admin":
        return True, "Allowed: server-verified admin role has full read access."
    if doc["classification"] == "public":
        return True, "Allowed: document classification is public."
    if doc["owner_id"] == actor["id"]:
        return True, "Allowed: authenticated caller owns this document."
    if actor["role"] == "analyst" and doc["classification"] == "internal":
        return True, "Allowed: analyst role may review internal documents."
    return False, f"Denied: {actor['role']} '{actor['username']}' does not own this {doc['classification']} document."


def list_access_overview(db: sqlite3.Connection, actor_username: str = "alice") -> dict[str, Any]:
    actor = get_actor(db, actor_username) or get_actor(db, "alice")
    users = db.execute(
        "SELECT id, username, display_name, role, department FROM lab_users ORDER BY id"
    ).fetchall()
    docs = db.execute(
        """
        SELECT d.id, d.owner_id, u.username AS owner_username, d.title,
               d.classification, d.summary
        FROM documents d
        JOIN lab_users u ON u.id = d.owner_id
        ORDER BY d.id
        """
    ).fetchall()

    doc_list = []
    for d in docs:
        d_dict = dict(d)
        allowed, reason = can_read_document(actor, d_dict) if actor else (False, "No actor")
        d_dict["authorized_for_actor"] = allowed
        d_dict["policy_reason"] = reason
        doc_list.append(d_dict)

    return {
        "actor": actor,
        "personas": [dict(u) for u in users],
        "documents": doc_list,
        "rbac_matrix": ROLE_PERMISSIONS,
    }


def fetch_document(
    db: sqlite3.Connection, actor_username: str, doc_id: int, mode: str
) -> tuple[dict[str, Any], int]:
    actor = get_actor(db, actor_username)
    if not actor:
        return {"ok": False, "error": "Unknown lab persona."}, 400

    row = db.execute(
        """
        SELECT d.id, d.owner_id, u.username AS owner_username, d.title,
               d.classification, d.summary, d.content, d.updated_at
        FROM documents d
        JOIN lab_users u ON u.id = d.owner_id
        WHERE d.id = ?
        """,
        (doc_id,),
    ).fetchone()
    if not row:
        return {"ok": False, "error": "Document not found."}, 404

    doc = dict(row)
    allowed, reason = can_read_document(actor, doc)

    if mode == "before":
        if not allowed:
            log_activity(
                db, "lab", "access-control",
                "Observed IDOR exposure",
                f"Vulnerable mode allowed {actor['username']} ({actor['role']}) to read doc #{doc_id} owned by {doc['owner_username']}.",
                severity="warning",
            )
            db.commit()
        return {
            "ok": True,
            "mode": "before",
            "access_granted": True,
            "should_have_been_allowed": allowed,
            "idor_exposed": not allowed,
            "decision_reason": (
                "No ownership or role check executed — returned record directly by numeric ID."
                if not allowed
                else "Caller happened to be authorized, though the endpoint performed no check."
            ),
            "document": doc,
        }, 200

    # Hardened ('after') mode: deny-by-default server-side check
    if not allowed:
        log_activity(
            db, "lab", "access-control",
            "Blocked unauthorized document read",
            f"Hardened RBAC denied {actor['username']} ({actor['role']}) access to doc #{doc_id}.",
            severity="success",
        )
        db.commit()
        return {
            "ok": False,
            "mode": "after",
            "access_granted": False,
            "should_have_been_allowed": False,
            "idor_exposed": False,
            "decision_reason": reason,
            "error": "403 Forbidden — Access denied by server-side RBAC policy.",
            "document": None,
        }, 403

    return {
        "ok": True,
        "mode": "after",
        "access_granted": True,
        "should_have_been_allowed": True,
        "idor_exposed": False,
        "decision_reason": reason,
        "document": doc,
    }, 200


def attempt_admin_action(
    db: sqlite3.Connection, actor_username: str, claimed_role: str | None, mode: str
) -> tuple[dict[str, Any], int]:
    actor = get_actor(db, actor_username)
    if not actor:
        return {"ok": False, "error": "Unknown lab persona."}, 400

    sanitized_claim = (claimed_role or actor["role"]).strip().lower()

    if mode == "before":
        # Intentionally models trusting a client-supplied role claim (CWE-862 / mass assignment)
        granted = sanitized_claim == "admin"
        if granted and actor["role"] != "admin":
            log_activity(
                db, "lab", "access-control",
                "Simulated privilege escalation",
                f"Vulnerable mode trusted client claim role='{sanitized_claim}' for {actor['username']} (real role: {actor['role']}).",
                severity="warning",
            )
            db.commit()
        return {
            "ok": granted,
            "mode": "before",
            "server_role": actor["role"],
            "client_claimed_role": sanitized_claim,
            "privilege_escalated": granted and actor["role"] != "admin",
            "message": (
                "Key rotation simulated! Endpoint trusted client-supplied role='admin'."
                if granted
                else "Blocked only because client claimed a non-admin role."
            ),
        }, (200 if granted else 403)

    # Hardened ('after'): strictly ignore client-supplied role field
    if actor["role"] != "admin":
        log_activity(
            db, "lab", "access-control",
            "Blocked role-spoofing attempt",
            f"Hardened endpoint ignored client role='{sanitized_claim}' and enforced server role='{actor['role']}'.",
            severity="success",
        )
        db.commit()
        return {
            "ok": False,
            "mode": "after",
            "server_role": actor["role"],
            "client_claimed_role": sanitized_claim,
            "privilege_escalated": False,
            "message": f"403 Forbidden — Ignored client claim '{sanitized_claim}'. Server session role is '{actor['role']}'.",
        }, 403

    return {
        "ok": True,
        "mode": "after",
        "server_role": actor["role"],
        "client_claimed_role": sanitized_claim,
        "privilege_escalated": False,
        "message": "Simulated key rotation approved for server-verified admin.",
    }, 200
