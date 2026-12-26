"""Regression tests for Lab 2: Access-Control Design (IDOR & RBAC)."""

from __future__ import annotations

from conftest import post_json


def test_before_mode_demonstrates_idor(client, csrf_token):
    resp = post_json(
        client, "/api/labs/access-control/document",
        {"actor": "alice", "doc_id": 5, "mode": "before"},
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["idor_exposed"] is True


def test_after_mode_denies_idor_access_to_admin_document(client, csrf_token):
    resp = post_json(
        client, "/api/labs/access-control/document",
        {"actor": "alice", "doc_id": 5, "mode": "after"},
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 403
    assert body["access_granted"] is False
    assert body["document"] is None


def test_after_mode_allows_owner_and_admin_access(client, csrf_token):
    owner_resp = post_json(
        client, "/api/labs/access-control/document",
        {"actor": "alice", "doc_id": 2, "mode": "after"},
        csrf_token,
    )
    admin_resp = post_json(
        client, "/api/labs/access-control/document",
        {"actor": "admin", "doc_id": 5, "mode": "after"},
        csrf_token,
    )
    assert owner_resp.status_code == 200
    assert admin_resp.status_code == 200


def test_after_mode_blocks_client_supplied_role_spoofing(client, csrf_token):
    spoof_before = post_json(
        client, "/api/labs/access-control/admin-action",
        {"actor": "alice", "claimed_role": "admin", "mode": "before"},
        csrf_token,
    )
    spoof_after = post_json(
        client, "/api/labs/access-control/admin-action",
        {"actor": "alice", "claimed_role": "admin", "mode": "after"},
        csrf_token,
    )
    assert spoof_before.status_code == 200
    assert spoof_before.get_json()["privilege_escalated"] is True
    assert spoof_after.status_code == 403
    assert spoof_after.get_json()["privilege_escalated"] is False
