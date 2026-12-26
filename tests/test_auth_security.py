"""Regression tests for Lab 1: Authentication Security."""

from __future__ import annotations

from conftest import post_json


def test_before_mode_exposes_user_enumeration(client, csrf_token):
    unknown = post_json(
        client, "/api/labs/auth-security/login",
        {"username": "ghost_user", "password": "wrong", "mode": "before"},
        csrf_token,
    )
    wrong_pw = post_json(
        client, "/api/labs/auth-security/login",
        {"username": "alice", "password": "wrong", "mode": "before"},
        csrf_token,
    )
    assert unknown.status_code == 404
    assert wrong_pw.status_code == 401
    assert unknown.get_json()["leaks_account_existence"] is True
    assert wrong_pw.get_json()["leaks_account_existence"] is True


def test_after_mode_returns_uniform_error_for_unknown_and_wrong_password(client, csrf_token):
    unknown = post_json(
        client, "/api/labs/auth-security/login",
        {"username": "nonexistent_user", "password": "BadPassword1!", "mode": "after"},
        csrf_token,
    )
    wrong_pw = post_json(
        client, "/api/labs/auth-security/login",
        {"username": "alice", "password": "BadPassword1!", "mode": "after"},
        csrf_token,
    )
    assert unknown.status_code == 401
    assert wrong_pw.status_code == 401
    assert unknown.get_json()["message"] == wrong_pw.get_json()["message"]
    assert unknown.get_json()["leaks_account_existence"] is False
    assert wrong_pw.get_json()["leaks_account_existence"] is False


def test_after_mode_accepts_valid_credentials_with_adaptive_hash(client, csrf_token):
    resp = post_json(
        client, "/api/labs/auth-security/login",
        {"username": "alice", "password": "Alice!Safe2026#", "mode": "after"},
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["ok"] is True
    assert "scrypt" in body["hash_algorithm"]


def test_after_mode_enforces_lockout_after_five_failures(client, csrf_token):
    for _ in range(5):
        r = post_json(
            client, "/api/labs/auth-security/login",
            {"username": "bob", "password": "WrongPassword1!", "mode": "after"},
            csrf_token,
        )
        assert r.status_code == 401

    locked = post_json(
        client, "/api/labs/auth-security/login",
        {"username": "bob", "password": "Bob!Analyst99#", "mode": "after"},
        csrf_token,
    )
    assert locked.status_code == 429
    assert locked.get_json()["status"] == "locked_out"


def test_password_policy_rejects_common_and_accepts_strong(client, csrf_token):
    weak = post_json(
        client, "/api/labs/auth-security/password-check",
        {"password": "password123"},
        csrf_token,
    ).get_json()
    strong = post_json(
        client, "/api/labs/auth-security/password-check",
        {"password": "Strong!Passphrase99"},
        csrf_token,
    ).get_json()
    assert weak["passed"] is False
    assert strong["passed"] is True
    assert strong["score"] == 100
