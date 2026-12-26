"""Safe in-app runner (batch + live SSE streaming) for the pytest security regression suite."""

from __future__ import annotations

import json
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .config import BASE_DIR
from .db import log_activity, utc_now_iso

# Strict allowlist — user input can never pass arbitrary paths or pytest flags.
ALLOWED_SUITES: dict[str, list[str]] = {
    "all": ["tests"],
    "auth-security": ["tests/test_auth_security.py"],
    "access-control": ["tests/test_access_control.py"],
    "input-validation": ["tests/test_input_validation.py"],
    "session-management": ["tests/test_session_management.py"],
    "sql-queries": ["tests/test_sql_queries.py"],
    "security-headers": ["tests/test_security_headers.py"],
    "csrf-protection": ["tests/test_csrf_lab.py"],
    "file-uploads": ["tests/test_upload_lab.py"],
    "integration": ["tests/test_app_integration.py"],
}

SUITE_LABELS = [
    {"id": "all", "label": "Full Regression Suite"},
    {"id": "auth-security", "label": "Lab 1: Authentication Security"},
    {"id": "access-control", "label": "Lab 2: Access Control (IDOR / RBAC)"},
    {"id": "input-validation", "label": "Lab 3: Input Validation & Encoding"},
    {"id": "session-management", "label": "Lab 4: Session Management"},
    {"id": "sql-queries", "label": "Lab 5: SQL Query Safety"},
    {"id": "security-headers", "label": "Lab 6: Security Headers"},
    {"id": "csrf-protection", "label": "Lab 7: CSRF Protection"},
    {"id": "file-uploads", "label": "Lab 8: Safe File Uploads"},
    {"id": "integration", "label": "Platform Integration & Rate Limit"},
]

_PYTEST_LINE_RE = re.compile(
    r"^(tests/[^\s:]+\.py)::([^\s]+)\s+(PASSED|FAILED|ERROR|SKIPPED)"
)


def _classify_lab_id(identifier: str) -> str:
    lower = identifier.lower()
    if "auth" in lower:
        return "auth-security"
    if "access" in lower:
        return "access-control"
    if "validation" in lower:
        return "input-validation"
    if "session" in lower:
        return "session-management"
    if "sql" in lower:
        return "sql-queries"
    if "header" in lower:
        return "security-headers"
    if "csrf" in lower:
        return "csrf-protection"
    if "upload" in lower:
        return "file-uploads"
    return "integration"


def _persist_summary(db: sqlite3.Connection, summary: dict[str, Any]) -> int:
    cur = db.execute(
        """
        INSERT INTO test_runs (total, passed, failed, skipped, duration_ms, scope, results_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            summary["total"],
            summary["passed"],
            summary["failed"],
            summary["skipped"],
            summary["duration_ms"],
            summary["scope"],
            json.dumps(summary),
            summary["created_at"],
        ),
    )
    log_activity(
        db,
        "test",
        None if summary["scope"] == "all" else summary["scope"],
        f"Ran regression suite ({summary['scope']})",
        f"{summary['passed']}/{summary['total']} tests passed in {summary['duration_ms']}ms.",
        severity="success" if summary["failed"] == 0 and summary["total"] > 0 else "warning",
    )
    db.commit()
    return int(cur.lastrowid)


def _parse_junit_xml(xml_path: Path) -> tuple[list[dict[str, Any]], int, int, int]:
    cases: list[dict[str, Any]] = []
    passed = failed = skipped = 0
    if not xml_path.exists() or xml_path.stat().st_size == 0:
        return cases, passed, failed, skipped

    # Parses only locally generated pytest JUnit XML temp file.
    tree = ET.parse(xml_path)  # nosec B314
    root = tree.getroot()
    for tc in root.iter("testcase"):
        classname = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "")
        tc_time_ms = int(float(tc.attrib.get("time", "0")) * 1000)
        failure_el = tc.find("failure")
        error_el = tc.find("error")
        skip_el = tc.find("skipped")

        if failure_el is not None:
            status = "failed"
            message = (failure_el.attrib.get("message") or failure_el.text or "")[:300]
            failed += 1
        elif error_el is not None:
            status = "failed"
            message = (error_el.attrib.get("message") or error_el.text or "")[:300]
            failed += 1
        elif skip_el is not None:
            status = "skipped"
            message = (skip_el.attrib.get("message") or "")[:200]
            skipped += 1
        else:
            status = "passed"
            message = "Assertion passed"
            passed += 1

        cases.append(
            {
                "name": name,
                "suite": classname.split(".")[-1] if classname else "suite",
                "lab_id": _classify_lab_id(classname),
                "status": status,
                "duration_ms": tc_time_ms,
                "message": message,
            }
        )
    return cases, passed, failed, skipped


def run_regression_suite(db: sqlite3.Connection, scope: str = "all") -> dict[str, Any]:
    """Execute pytest for an allowlisted scope and persist structured results."""
    chosen_scope = scope if scope in ALLOWED_SUITES else "all"
    targets = ALLOWED_SUITES[chosen_scope]

    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
        xml_path = Path(tmp.name)

    start = time.perf_counter()
    try:
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            *targets,
            "-q",
            "--no-header",
            "-o",
            "cache_dir=/tmp/pytest_cache",
            f"--junitxml={xml_path}",
        ]
        proc = subprocess.run(
            cmd,
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        duration_ms = int((time.perf_counter() - start) * 1000)
        cases, passed, failed, skipped = _parse_junit_xml(xml_path)
        summary = {
            "scope": chosen_scope,
            "total": len(cases),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "duration_ms": duration_ms,
            "exit_code": proc.returncode,
            "cases": cases,
            "output_tail": "\n".join((proc.stdout + "\n" + proc.stderr).strip().splitlines()[-12:]),
            "created_at": utc_now_iso(),
        }
        summary["id"] = _persist_summary(db, summary)
        return summary
    finally:
        xml_path.unlink(missing_ok=True)


def _sse_event(event_name: str, data: dict[str, Any]) -> str:
    return f"event: {event_name}\ndata: {json.dumps(data)}\n\n"


def stream_regression_suite(db_path: Path, scope: str = "all") -> Iterator[str]:
    """Stream pytest results live as Server-Sent Events and persist the final run."""
    chosen_scope = scope if scope in ALLOWED_SUITES else "all"
    targets = ALLOWED_SUITES[chosen_scope]

    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
        xml_path = Path(tmp.name)

    start = time.perf_counter()
    cmd = [
        sys.executable,
        "-u",
        "-m",
        "pytest",
        *targets,
        "-v",
        "--no-header",
        "--tb=short",
        "-o",
        "cache_dir=/tmp/pytest_cache",
        f"--junitxml={xml_path}",
    ]
    yield _sse_event("start", {"scope": chosen_scope, "started_at": utc_now_iso()})

    streamed_cases: list[dict[str, Any]] = []
    passed = failed = skipped = 0
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.strip()
            match = _PYTEST_LINE_RE.match(line)
            if not match:
                continue
            file_path, test_name, raw_status = match.groups()
            status = "passed" if raw_status == "PASSED" else ("skipped" if raw_status == "SKIPPED" else "failed")
            if status == "passed":
                passed += 1
            elif status == "skipped":
                skipped += 1
            else:
                failed += 1
            suite_name = Path(file_path).stem
            case = {
                "name": test_name,
                "suite": suite_name,
                "lab_id": _classify_lab_id(suite_name),
                "status": status,
                "duration_ms": int((time.perf_counter() - start) * 1000),
                "message": "Assertion passed" if status == "passed" else raw_status,
            }
            streamed_cases.append(case)
            yield _sse_event(
                "case",
                {
                    "case": case,
                    "counts": {
                        "total": len(streamed_cases),
                        "passed": passed,
                        "failed": failed,
                        "skipped": skipped,
                    },
                },
            )

        proc.wait(timeout=60)
        duration_ms = int((time.perf_counter() - start) * 1000)
        xml_cases, xp, xf, xs = _parse_junit_xml(xml_path)
        final_cases = xml_cases if xml_cases else streamed_cases
        summary = {
            "scope": chosen_scope,
            "total": len(final_cases),
            "passed": xp if xml_cases else passed,
            "failed": xf if xml_cases else failed,
            "skipped": xs if xml_cases else skipped,
            "duration_ms": duration_ms,
            "exit_code": proc.returncode,
            "cases": final_cases,
            "output_tail": "",
            "created_at": utc_now_iso(),
        }
        conn = sqlite3.connect(str(db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            summary["id"] = _persist_summary(conn, summary)
        finally:
            conn.close()
        yield _sse_event("done", {"run": summary})
    except (OSError, subprocess.SubprocessError, sqlite3.Error, ValueError, ET.ParseError) as exc:
        if proc and proc.poll() is None:
            proc.kill()
        yield _sse_event("error", {"error": str(exc)})
    finally:
        xml_path.unlink(missing_ok=True)


def get_latest_test_run(db: sqlite3.Connection) -> dict[str, Any] | None:
    row = db.execute(
        "SELECT id, results_json FROM test_runs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if not row:
        return None
    data = json.loads(row["results_json"])
    data["id"] = row["id"]
    return data


def get_test_history(db: sqlite3.Connection, limit: int = 8) -> list[dict[str, Any]]:
    rows = db.execute(
        """
        SELECT id, total, passed, failed, skipped, duration_ms, scope, created_at
        FROM test_runs ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]
