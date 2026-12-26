"""Regression tests for Lab 4: Secure Session Management."""

from __future__ import annotations

from conftest import post_json


def test_after_mode_rotates_token_and_revokes_preauth_session(client, csrf_token):
    pre = post_json(
        client, "/api/labs/session-management/preauth",
        {"mode": "after"},
        csrf_token,
    ).get_json()["session"]
    old_token = pre["raw_token"]

    login = post_json(
        client, "/api/labs/session-management/login",
        {"username": "alice", "mode": "after", "existing_token": old_token},
        csrf_token,
    ).get_json()
    new_token = login["session"]["raw_token"]

    assert login["rotated"] is True
    assert login["fixation_vulnerable"] is False
    assert new_token != old_token
    assert len(new_token) >= 32
    assert "HttpOnly" in login["session"]["cookie_header"]
    assert "SameSite=Lax" in login["session"]["cookie_header"]

    replay_old = post_json(
        client, "/api/labs/session-management/validate",
        {"token": old_token},
        csrf_token,
    )
    assert replay_old.status_code == 401


def test_after_mode_enforces_idle_timeout_and_csrf(client, csrf_token):
    login = post_json(
        client, "/api/labs/session-management/login",
        {"username": "bob", "mode": "after"},
        csrf_token,
    ).get_json()["session"]

    idle_resp = post_json(
        client, "/api/labs/session-management/validate",
        {"token": login["raw_token"], "simulate_idle_minutes": 20},
        csrf_token,
    )
    csrf_resp = post_json(
        client, "/api/labs/session-management/validate",
        {"token": login["raw_token"], "require_csrf": True, "submitted_csrf": "bad"},
        csrf_token,
    )
    assert idle_resp.status_code == 401
    assert csrf_resp.status_code == 403


def test_after_mode_logout_revokes_token_server_side(client, csrf_token):
    login = post_json(
        client, "/api/labs/session-management/login",
        {"username": "alice", "mode": "after"},
        csrf_token,
    ).get_json()["session"]

    out = post_json(
        client, "/api/labs/session-management/logout",
        {"token": login["raw_token"], "mode": "after"},
        csrf_token,
    ).get_json()
    assert out["server_revoked"] is True

    replay = post_json(
        client, "/api/labs/session-management/validate",
        {"token": login["raw_token"]},
        csrf_token,
    )
    assert replay.status_code == 401
