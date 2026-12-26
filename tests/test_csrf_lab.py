"""Regression tests for Lab 7: CSRF Protection."""

from __future__ import annotations

from conftest import post_json


def test_before_mode_allows_forged_cross_site_transfer(client, csrf_token):
    resp = post_json(
        client,
        "/api/labs/csrf-protection/transfer",
        {
            "mode": "before",
            "origin": "https://evil-promo.example",
            "sec_fetch_site": "cross-site",
            "include_token": False,
            "samesite_cookie_mode": "None",
            "amount": 500,
            "recipient": "attacker-acct",
        },
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["csrf_exploited"] is True


def test_after_mode_blocks_cross_site_missing_token_and_wrong_token(client, csrf_token):
    for token_flag in (False, "wrong"):
        resp = post_json(
            client,
            "/api/labs/csrf-protection/transfer",
            {
                "mode": "after",
                "origin": "https://evil-promo.example",
                "sec_fetch_site": "cross-site",
                "include_token": token_flag,
                "samesite_cookie_mode": "Lax",
                "amount": 500,
                "recipient": "attacker-acct",
            },
            csrf_token,
        )
        body = resp.get_json()
        assert resp.status_code == 403
        assert body["executed"] is False
        assert body["csrf_exploited"] is False


def test_after_mode_allows_legitimate_same_origin_transfer_with_valid_token(client, csrf_token):
    resp = post_json(
        client,
        "/api/labs/csrf-protection/transfer",
        {
            "mode": "after",
            "origin": "http://127.0.0.1:5000",
            "sec_fetch_site": "same-origin",
            "include_token": True,
            "samesite_cookie_mode": "Lax",
            "amount": 40,
            "recipient": "study-group",
        },
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["executed"] is True
    assert body["checks"]["csrf_token_checked"] is True
