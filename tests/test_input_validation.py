"""Regression tests for Lab 3: Input Validation & Output Encoding."""

from __future__ import annotations

from conftest import post_json


def test_after_mode_escapes_html_markup_in_comment(client, csrf_token):
    resp = post_json(
        client, "/api/labs/input-validation/test",
        {
            "mode": "after",
            "payload": {
                "username": "alice_sec",
                "email": "alice@securelab.local",
                "website": "https://owasp.org",
                "quantity": 2,
                "comment": '<script>alert("xss")</script>',
            },
        },
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["markup_escaped"] is True
    assert "<script>" not in body["encoded_html_source"]
    assert "&lt;script&gt;" in body["encoded_html_source"]


def test_after_mode_rejects_javascript_uri_scheme(client, csrf_token):
    resp = post_json(
        client, "/api/labs/input-validation/test",
        {
            "mode": "after",
            "payload": {
                "username": "alice_sec",
                "email": "alice@securelab.local",
                "website": "javascript:alert(1)",
                "quantity": 1,
                "comment": "hello",
            },
        },
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 400
    assert "website" in body["errors"]


def test_after_mode_rejects_bad_quantity_email_and_username(client, csrf_token):
    resp = post_json(
        client, "/api/labs/input-validation/test",
        {
            "mode": "after",
            "payload": {
                "username": "x; DROP TABLE users",
                "email": "invalid-email",
                "website": "http://not-https.example",
                "quantity": -10,
                "comment": "testing bounds",
            },
        },
        csrf_token,
    )
    errors = resp.get_json()["errors"]
    assert resp.status_code == 400
    assert {"username", "email", "website", "quantity"}.issubset(errors.keys())


def test_after_mode_rejects_boolean_as_quantity(client, csrf_token):
    resp = post_json(
        client, "/api/labs/input-validation/test",
        {
            "mode": "after",
            "payload": {
                "username": "valid_user",
                "email": "valid@securelab.local",
                "website": "https://example.org",
                "quantity": True,
                "comment": "Boolean should not sneak through as int 1",
            },
        },
        csrf_token,
    )
    assert resp.status_code == 400
    assert "quantity" in resp.get_json()["errors"]
