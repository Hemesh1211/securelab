"""Regression tests for Lab 5: Secure Database Queries."""

from __future__ import annotations

from conftest import post_json


def test_before_mode_demonstrates_boolean_sqli_and_column_leak(client, csrf_token):
    resp = post_json(
        client, "/api/labs/sql-queries/search",
        {"term": "' OR '1'='1", "sort": "name", "direction": "asc", "mode": "before"},
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["injection_succeeded"] is True
    assert body["exposes_internal_fields"] is True


def test_after_mode_neutralizes_boolean_sqli_and_hides_internal_cost(client, csrf_token):
    resp = post_json(
        client, "/api/labs/sql-queries/search",
        {"term": "' OR '1'='1", "sort": "name", "direction": "asc", "mode": "after"},
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["injection_succeeded"] is False
    assert body["row_count"] == 0
    assert body["exposes_internal_fields"] is False
    assert "?" in body["sql_executed"]


def test_after_mode_normal_search_excludes_internal_cost(client, csrf_token):
    resp = post_json(
        client, "/api/labs/sql-queries/search",
        {"term": "MFA", "sort": "price", "direction": "desc", "mode": "after"},
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["row_count"] == 1
    assert "internal_cost_cents" not in body["rows"][0]


def test_after_mode_allowlists_order_by_identifier(client, csrf_token):
    resp = post_json(
        client, "/api/labs/sql-queries/search",
        {"term": "", "sort": "name; DROP TABLE catalog_items; --", "direction": "asc", "mode": "after"},
        csrf_token,
    )
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["sort_column_used"] == "name"
    assert body["untrusted_sort_fell_back_to_allowlist"] is True
