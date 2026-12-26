"""Regression tests for Lab 6: Security Header Configuration."""

from __future__ import annotations

from conftest import post_json


def test_application_responses_include_hardened_security_headers(client):
    resp = client.get("/")
    headers = resp.headers
    assert resp.status_code == 200
    assert "default-src 'self'" in headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in headers.get("Content-Security-Policy", "")
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "camera=()" in headers.get("Permissions-Policy", "")
    assert headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    assert headers.get("Cross-Origin-Resource-Policy") == "same-origin"
    assert "no-store" in headers.get("Cache-Control", "")
    assert headers.get("Server") == "SecureLab"


def test_probe_before_scores_lower_than_after(client, csrf_token):
    probe_before = client.get("/api/labs/security-headers/probe?mode=before")
    probe_after = client.get("/api/labs/security-headers/probe?mode=after")
    assert "Content-Security-Policy" not in probe_before.headers
    assert "Content-Security-Policy" in probe_after.headers

    audit_before = post_json(
        client, "/api/labs/security-headers/audit", {"mode": "before"}, csrf_token
    ).get_json()["audit"]
    audit_after = post_json(
        client, "/api/labs/security-headers/audit", {"mode": "after"}, csrf_token
    ).get_json()["audit"]
    assert audit_before["score"] < 30
    assert audit_after["score"] == 100
    assert audit_after["grade"] == "A+"


def test_custom_policy_penalizes_weak_csp(client, csrf_token):
    res = post_json(
        client,
        "/api/labs/security-headers/audit",
        {
            "mode": "custom",
            "enabled_headers": {
                "Content-Security-Policy": True,
                "X-Content-Type-Options": True,
                "X-Frame-Options": True,
                "Referrer-Policy": True,
                "Permissions-Policy": True,
                "Cross-Origin-Opener-Policy": True,
                "Cross-Origin-Resource-Policy": True,
                "Cache-Control": True,
                "Hide-Server": True,
            },
            "custom_csp": "default-src *; script-src 'self' 'unsafe-eval'",
        },
        csrf_token,
    ).get_json()["audit"]
    csp_finding = next(f for f in res["findings"] if f["header"] == "Content-Security-Policy")
    assert csp_finding["quality"] == "weak"
    assert res["score"] < 100
