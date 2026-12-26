"""Regression tests for Lab 8: Safe File Upload Handling."""

from __future__ import annotations

from conftest import post_json


def test_before_mode_flags_path_traversal_and_double_extension(client, csrf_token):
    resp = post_json(
        client,
        "/api/labs/file-uploads/simulate",
        {
            "mode": "before",
            "filename": "../../etc/cron.d/evil.sh",
            "claimed_mime": "text/plain",
            "content_kind": "plain_text",
            "size_bytes": 512,
        },
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert len(body["risks_detected"]) >= 2


def test_after_mode_rejects_traversal_double_ext_oversize_and_spoofed_magic(client, csrf_token):
    cases = [
        {"filename": "../../evil.sh", "claimed_mime": "text/plain", "content_kind": "plain_text", "size_bytes": 100},
        {"filename": "avatar.php.png", "claimed_mime": "image/png", "content_kind": "php_text", "size_bytes": 1024},
        {"filename": "welcome.png", "claimed_mime": "image/png", "content_kind": "html_text", "size_bytes": 900},
        {"filename": "huge.pdf", "claimed_mime": "application/pdf", "content_kind": "pdf_magic", "size_bytes": 2 * 1024 * 1024},
    ]
    for payload in cases:
        resp = post_json(
            client,
            "/api/labs/file-uploads/simulate",
            {"mode": "after", **payload},
            csrf_token,
        )
        assert resp.status_code == 400
        assert resp.get_json()["accepted"] is False


def test_after_mode_accepts_valid_png_renames_uuid_and_sets_attachment_headers(client, csrf_token):
    resp = post_json(
        client,
        "/api/labs/file-uploads/simulate",
        {
            "mode": "after",
            "filename": "badge_diagram.png",
            "claimed_mime": "image/png",
            "content_kind": "png_magic",
            "size_bytes": 18420,
        },
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["accepted"] is True
    assert body["stored_key"] != "badge_diagram.png"
    assert body["stored_key"].endswith(".png")
    assert "attachment" in body["download_headers"]["Content-Disposition"]
    assert body["download_headers"]["X-Content-Type-Options"] == "nosniff"
