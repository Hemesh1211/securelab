"""Security assessment report generator and Markdown/JSON exporters."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from .db import log_activity, utc_now_iso
from .lab_catalog import LABS
from .security import HARDENED_HEADERS, audit_headers, grade_from_score
from .test_runner import get_latest_test_run


def build_live_assessment(db: sqlite3.Connection) -> dict[str, Any]:
    """Assemble live posture from lab completion, automated tests, and header hardening."""
    progress_rows = {
        r["lab_id"]: dict(r)
        for r in db.execute("SELECT * FROM lab_progress").fetchall()
    }
    latest_run = get_latest_test_run(db)
    header_audit = audit_headers(dict(HARDENED_HEADERS, **{"Cache-Control": "no-store", "Server": "SecureLab"}))

    lab_statuses = []
    completed_count = 0
    for lab in LABS:
        p = progress_rows.get(lab["id"], {})
        completed = bool(p.get("completed"))
        if completed:
            completed_count += 1
        steps_done = sum(
            1 for key in ("explored_before", "verified_after", "quiz_passed") if p.get(key)
        )
        lab_statuses.append(
            {
                "id": lab["id"],
                "title": lab["title"],
                "cwe": lab["cwe"],
                "owasp": lab["owasp"],
                "difficulty": lab["difficulty"],
                "explored_before": bool(p.get("explored_before")),
                "verified_after": bool(p.get("verified_after")),
                "quiz_passed": bool(p.get("quiz_passed")),
                "quiz_score": int(p.get("quiz_score", 0)),
                "completed": completed,
                "steps_done": steps_done,
                "status": "Remediated" if completed else ("In Progress" if steps_done > 0 else "Open"),
                "severity": "High" if lab["id"] in {"access-control", "sql-queries", "auth-security"} else "Medium",
                "remediation": lab["how_fixed"],
            }
        )

    learning_pct = round((completed_count / len(LABS)) * 100) if LABS else 0
    test_pct = (
        round((latest_run["passed"] / latest_run["total"]) * 100)
        if latest_run and latest_run.get("total", 0) > 0
        else 0
    )
    header_pct = int(header_audit["score"])

    # Weighted readiness index: 40% lab completion, 35% regression tests, 25% header posture
    overall_score = round((learning_pct * 0.40) + (test_pct * 0.35) + (header_pct * 0.25))
    grade = grade_from_score(overall_score)

    return {
        "generated_at": utc_now_iso(),
        "overall_score": overall_score,
        "grade": grade,
        "breakdown": {
            "learning_completion_pct": learning_pct,
            "completed_labs": completed_count,
            "total_labs": len(LABS),
            "regression_pass_pct": test_pct,
            "tests_passed": latest_run["passed"] if latest_run else 0,
            "tests_total": latest_run["total"] if latest_run else 0,
            "header_score": header_pct,
            "header_grade": header_audit["grade"],
        },
        "latest_test_run": (
            {
                "id": latest_run.get("id"),
                "scope": latest_run.get("scope"),
                "passed": latest_run.get("passed"),
                "failed": latest_run.get("failed"),
                "total": latest_run.get("total"),
                "duration_ms": latest_run.get("duration_ms"),
                "created_at": latest_run.get("created_at"),
            }
            if latest_run
            else None
        ),
        "header_audit": header_audit,
        "findings": lab_statuses,
        "environment": {
            "mode": "Isolated Local Educational Sandbox",
            "database": "SQLite (local WAL)",
            "headers_hardened": True,
            "csrf_enabled": True,
        },
    }


def save_report_snapshot(db: sqlite3.Connection, title: str | None = None) -> dict[str, Any]:
    assessment = build_live_assessment(db)
    report_title = (title or f"Security Assessment — {assessment['generated_at'][:10]}").strip()[:120]
    cur = db.execute(
        """
        INSERT INTO assessment_reports (title, overall_score, grade, summary_json, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            report_title,
            assessment["overall_score"],
            assessment["grade"],
            json.dumps(assessment),
            assessment["generated_at"],
        ),
    )
    log_activity(
        db, "report", None,
        "Generated security assessment report",
        f"Snapshot '{report_title}' scored {assessment['overall_score']}/100 ({assessment['grade']}).",
        severity="info",
    )
    db.commit()
    assessment["id"] = cur.lastrowid
    assessment["title"] = report_title
    return assessment


def list_report_snapshots(db: sqlite3.Connection, limit: int = 12) -> list[dict[str, Any]]:
    rows = db.execute(
        """
        SELECT id, title, overall_score, grade, created_at
        FROM assessment_reports ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_report_snapshot(db: sqlite3.Connection, report_id: int) -> dict[str, Any] | None:
    row = db.execute(
        "SELECT id, title, summary_json FROM assessment_reports WHERE id = ?",
        (report_id,),
    ).fetchone()
    if not row:
        return None
    data = json.loads(row["summary_json"])
    data["id"] = row["id"]
    data["title"] = row["title"]
    return data


def render_report_markdown(report: dict[str, Any]) -> str:
    """Export an assessment report as clean, portfolio-ready Markdown."""
    b = report["breakdown"]
    lines = [
        f"# {report.get('title', 'SecureLab Security Assessment Report')}",
        "",
        f"- **Generated:** `{report['generated_at']}`",
        f"- **Overall Posture Score:** **{report['overall_score']}/100 (Grade {report['grade']})**",
        f"- **Environment:** {report['environment']['mode']}",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Lab Completion | {b['completed_labs']}/{b['total_labs']} ({b['learning_completion_pct']}%) |",
        f"| Automated Regression Tests | {b['tests_passed']}/{b['tests_total']} ({b['regression_pass_pct']}%) |",
        f"| HTTP Security Header Audit | {b['header_score']}/100 (Grade {b['header_grade']}) |",
        "",
        "## Module Remediation Status",
        "",
        "| Module | OWASP / CWE | Severity | Status | Quiz |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in report["findings"]:
        lines.append(
            f"| {f['title']} | {f['owasp']} (`{f['cwe']}`) | {f['severity']} | {f['status']} | {f['quiz_score']}% |"
        )
    lines.extend([
        "",
        "## HTTP Response Header Audit",
        "",
        "| Header | Status | Earned | CWE |",
        "| :--- | :--- | :--- | :--- |",
    ])
    for h in report["header_audit"]["findings"]:
        lines.append(f"| `{h['header']}` | {h['quality']} | {h['earned']}/{h['weight']} | {h['cwe']} |")
    lines.extend([
        "",
        "## Disclaimer",
        "",
        "Generated by SecureLab, an isolated local educational web application security platform. All vulnerable comparisons execute strictly against synthetic local sandbox data.",
        "",
    ])
    return "\n".join(lines)
