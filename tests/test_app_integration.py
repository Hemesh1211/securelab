"""Integration tests for SecureLab routes, CSP nonces, CSRF, rate limiting, SSE stream, quizzes, and reports."""

from __future__ import annotations

from conftest import post_json

from securelab import create_app
from securelab.config import TestConfig

ALL_LAB_IDS = [
    "auth-security",
    "access-control",
    "input-validation",
    "session-management",
    "sql-queries",
    "security-headers",
    "csrf-protection",
    "file-uploads",
]


def test_all_primary_pages_render_successfully(client):
    routes = ["/", "/compare", "/tests", "/reports", "/healthz", "/favicon.ico"] + [
        f"/labs/{lab_id}" for lab_id in ALL_LAB_IDS
    ]
    for route in routes:
        resp = client.get(route)
        expected = 204 if route == "/favicon.ico" else 200
        assert resp.status_code == expected, f"Expected {expected} for {route}, got {resp.status_code}"


def test_csp_uses_per_request_nonces_and_no_unsafe_inline(client):
    r1 = client.get("/")
    r2 = client.get("/")
    csp1 = r1.headers.get("Content-Security-Policy", "")
    csp2 = r2.headers.get("Content-Security-Policy", "")
    assert "unsafe-inline" not in csp1
    assert "'nonce-" in csp1
    assert csp1 != csp2


def test_rate_limiter_returns_429_and_retry_after_when_exceeded(tmp_path):
    class TightRateLimitConfig(TestConfig):
        DATABASE_PATH = tmp_path / "rl_test.db"
        RATE_LIMIT_ENABLED = True
        RATE_LIMIT_MAX_REQUESTS = 3
        RATE_LIMIT_WINDOW_SECONDS = 60

    rl_app = create_app(TightRateLimitConfig)
    rl_client = rl_app.test_client()

    for _ in range(3):
        r = rl_client.get("/api/dashboard/summary")
        assert r.status_code == 200
        assert "X-RateLimit-Remaining" in r.headers

    blocked = rl_client.get("/api/dashboard/summary")
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


def test_state_changing_api_rejects_missing_csrf_token(client):
    resp = client.post(
        "/api/labs/sql-queries/search",
        json={"term": "MFA", "mode": "after"},
    )
    assert resp.status_code == 403


def test_state_changing_api_rejects_wrong_csrf_token(client, csrf_token):
    assert csrf_token
    resp = client.post(
        "/api/reset",
        json={},
        headers={"X-CSRF-Token": "forged-token-value"},
    )
    assert resp.status_code == 403


def test_quiz_grading_and_progress_persistence(client, csrf_token):
    resp = post_json(
        client,
        "/api/labs/sql-queries/quiz",
        {"answers": {"q1": 1, "q2": 2}},
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["quiz"]["passed"] is True
    assert body["quiz"]["score"] == 100
    assert body["progress"]["quiz_passed"] == 1


def test_report_snapshot_and_exports(client, csrf_token):
    snap = post_json(
        client,
        "/api/reports/generate",
        {"title": "Regression Test Snapshot"},
        csrf_token,
    )
    assert snap.status_code == 200
    report_id = snap.get_json()["report"]["id"]

    md_resp = client.get(f"/api/reports/{report_id}/export?format=markdown")
    json_resp = client.get(f"/api/reports/{report_id}/export?format=json")
    assert md_resp.status_code == 200
    assert "text/markdown" in md_resp.content_type
    assert "Regression Test Snapshot" in md_resp.get_data(as_text=True)
    assert json_resp.status_code == 200
    assert json_resp.get_json()["title"] == "Regression Test Snapshot"


def test_sse_stream_endpoint_emits_live_events(client):
    resp = client.get("/api/tests/stream?scope=csrf-protection", buffered=True)
    assert resp.status_code == 200
    assert "text/event-stream" in resp.content_type
    payload = resp.get_data(as_text=True)
    assert "event: start" in payload
    assert "event: case" in payload
    assert "event: done" in payload


def test_session_cookie_flags_are_hardened(app):
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_unknown_lab_returns_404(client):
    assert client.get("/labs/does-not-exist").status_code == 404
