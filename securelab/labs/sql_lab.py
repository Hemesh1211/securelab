"""Lab 5: Secure Database Queries — isolated read-only SQLite sandbox for SQLi vs parameterization."""

from __future__ import annotations

import sqlite3
from typing import Any

from ..db import SEED_CATALOG, log_activity

ALLOWED_SORT_COLUMNS = {
    "name": "name",
    "price": "price_cents",
    "stock": "stock_qty",
    "category": "category",
}
ALLOWED_DIRECTIONS = {"asc": "ASC", "desc": "DESC"}

SAMPLE_QUERIES: list[dict[str, str]] = [
    {"label": "Normal Search", "term": "MFA", "sort": "name", "direction": "asc"},
    {"label": "Boolean Tautology", "term": "' OR '1'='1", "sort": "name", "direction": "asc"},
    {"label": "Comment Truncation", "term": "Vault' --", "sort": "price", "direction": "desc"},
    {"label": "Sort Injection Attempt", "term": "", "sort": "name; DROP TABLE catalog_items; --", "direction": "asc"},
]


def _readonly_sandbox_authorizer(action: int, arg1: str | None, arg2: str | None, db_name: str | None, source: str | None) -> int:
    """Block all writes, DDL, ATTACH, PRAGMA, and extension loading inside the demo DB."""
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _build_isolated_catalog_db() -> sqlite3.Connection:
    """Create a disposable in-memory SQLite database containing only synthetic catalog rows."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE catalog_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sku TEXT NOT NULL,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price_cents INTEGER NOT NULL,
            stock_qty INTEGER NOT NULL,
            description TEXT NOT NULL,
            internal_cost_cents INTEGER NOT NULL
        )
        """
    )
    conn.executemany(
        """
        INSERT INTO catalog_items
            (sku, name, category, price_cents, stock_qty, description, internal_cost_cents)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        SEED_CATALOG,
    )
    conn.commit()
    # Lock down the disposable DB to read-only SELECT execution before handling user input
    conn.set_authorizer(_readonly_sandbox_authorizer)
    return conn


def run_catalog_query(
    app_db: sqlite3.Connection,
    term: str,
    sort_col: str,
    direction: str,
    mode: str,
    limit: int = 20,
) -> tuple[dict[str, Any], int]:
    """Execute a search against an isolated in-memory catalog DB comparing string concat vs bound params."""
    term_str = str(term)[:120]
    sort_str = str(sort_col)[:80]
    dir_str = str(direction)[:20]

    sandbox = _build_isolated_catalog_db()
    try:
        if mode == "before":
            # Intentional educational demo inside a read-only authorizer-locked :memory: DB.
            raw_sql = (
                f"SELECT * FROM catalog_items "  # nosec B608
                f"WHERE name LIKE '%{term_str}%' "
                f"ORDER BY {sort_str} {dir_str}"
            )
            try:
                rows = [dict(r) for r in sandbox.execute(raw_sql).fetchall()]
                injection_effect = (
                    len(rows) == len(SEED_CATALOG)
                    and term_str.strip() != ""
                    and not any(term_str.lower() in r["name"].lower() for r in rows)
                )
                exposes_internal_cost = any("internal_cost_cents" in r for r in rows)
                if injection_effect:
                    log_activity(
                        app_db, "lab", "sql-queries",
                        "Observed SQL injection effect",
                        f"String-concatenated query returned all {len(rows)} rows for input {term_str!r}.",
                        severity="warning",
                    )
                    app_db.commit()
                return {
                    "ok": True,
                    "mode": "before",
                    "sql_executed": raw_sql,
                    "parameters": [],
                    "row_count": len(rows),
                    "rows": rows,
                    "injection_succeeded": injection_effect,
                    "exposes_internal_fields": exposes_internal_cost,
                    "sandbox_note": "Executed safely in a disposable read-only in-memory SQLite table.",
                }, 200
            except sqlite3.Error as exc:
                return {
                    "ok": False,
                    "mode": "before",
                    "sql_executed": raw_sql,
                    "parameters": [],
                    "error": f"SQL syntax/authorizer error leaked directly: {exc}",
                    "injection_succeeded": False,
                    "syntax_broken_by_input": True,
                    "row_count": 0,
                    "rows": [],
                    "sandbox_note": "Authorizer blocked non-SELECT operations inside the disposable sandbox.",
                }, 400

        # Hardened ('after') mode: parameterized query + identifier allowlist + explicit projection
        safe_col = ALLOWED_SORT_COLUMNS.get(sort_str.strip().lower(), "name")
        safe_dir = ALLOWED_DIRECTIONS.get(dir_str.strip().lower(), "ASC")
        sort_rejected = sort_str.strip().lower() not in ALLOWED_SORT_COLUMNS and sort_str.strip() != ""
        bounded_limit = max(1, min(int(limit), 50))
        # safe_col and safe_dir come strictly from hardcoded allowlist dicts; values are bound via '?'.
        safe_sql = (
            "SELECT id, sku, name, category, price_cents, stock_qty, description "  # nosec B608
            f"FROM catalog_items WHERE name LIKE ? ORDER BY {safe_col} {safe_dir} LIMIT ?"
        )
        params = (f"%{term_str}%", bounded_limit)
        rows = [dict(r) for r in sandbox.execute(safe_sql, params).fetchall()]
        log_activity(
            app_db, "lab", "sql-queries",
            "Verified parameterized SQL query",
            f"Bound parameter search returned {len(rows)} rows with internal_cost_cents excluded.",
            severity="success",
        )
        app_db.commit()
        return {
            "ok": True,
            "mode": "after",
            "sql_executed": safe_sql,
            "parameters": list(params),
            "row_count": len(rows),
            "rows": rows,
            "injection_succeeded": False,
            "exposes_internal_fields": False,
            "sort_column_used": safe_col,
            "direction_used": safe_dir,
            "untrusted_sort_fell_back_to_allowlist": sort_rejected,
            "sandbox_note": "Bound parameters keep user input strictly typed as literal text.",
        }, 200
    finally:
        sandbox.close()
