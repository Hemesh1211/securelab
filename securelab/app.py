"""SecureLab Flask application factory and HTTP routes."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    abort,
    g,
    jsonify,
    make_response,
    render_template,
    request,
    session,
    stream_with_context,
)

from .config import Config
from .db import (
    close_db,
    get_db,
    init_db,
    log_activity,
    reset_lab_data,
    update_lab_progress,
)
from .lab_catalog import (
    GLOSSARY,
    LAB_BY_ID,
    LABS,
    compute_badges,
    format_diff_lines,
    get_public_lab,
    grade_quiz,
)
from .labs import (
    access_lab,
    auth_lab,
    csrf_lab,
    headers_lab,
    session_lab,
    sql_lab,
    upload_lab,
    validation_lab,
)
from .rate_limit import SlidingWindowRateLimiter
from .reports import (
    build_live_assessment,
    get_report_snapshot,
    list_report_snapshots,
    render_report_markdown,
    save_report_snapshot,
)
from .security import (
    HARDENED_HEADERS,
    apply_security_headers,
    audit_headers,
    get_csrf_token,
    verify_csrf_token,
)
from .test_runner import (
    SUITE_LABELS,
    get_latest_test_run,
    get_test_history,
    run_regression_suite,
    stream_regression_suite,
)


def _require_csrf() -> None:
    """Enforce CSRF token verification on state-changing API endpoints."""
    token = request.headers.get("X-CSRF-Token")
    if not token and request.is_json:
        body = request.get_json(silent=True) or {}
        token = body.get("_csrf_token")
    if not verify_csrf_token(token):
        abort(403, description="Invalid or missing CSRF token.")


def _json_body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _get_lab_csrf_demo_token() -> str:
    token = session.get("_lab7_csrf_demo")
    if not token:
        token = csrf_lab.mint_demo_csrf_token()
        session["_lab7_csrf_demo"] = token
    return str(token)


def create_app(config_object: type[Config] | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(config_object or Config)

    # Ensure isolated SQLite database is initialized before serving traffic
    init_db(Path(app.config["DATABASE_PATH"]))

    # Per-IP sliding-window rate limiter for API routes
    limiter = SlidingWindowRateLimiter(
        max_requests=app.config.get("RATE_LIMIT_MAX_REQUESTS", 180),
        window_seconds=app.config.get("RATE_LIMIT_WINDOW_SECONDS", 60),
    )
    app.extensions["rate_limiter"] = limiter

    app.teardown_appcontext(close_db)

    @app.before_request
    def _security_before_request() -> Response | None:
        g.csp_nonce = secrets.token_urlsafe(16)
        if request.path.startswith("/api/") and app.config.get("RATE_LIMIT_ENABLED", True):
            client_ip = request.remote_addr or "local"
            allowed, remaining, reset_in, retry_after = limiter.check(client_ip)
            g.rate_limit_headers = {
                "X-RateLimit-Limit": str(limiter.max_requests),
                "X-RateLimit-Remaining": str(remaining),
                "X-RateLimit-Reset": str(reset_in),
            }
            if not allowed:
                resp = make_response(
                    jsonify(
                        {
                            "ok": False,
                            "error": "Rate limit exceeded. Please slow down and try again.",
                            "retry_after_seconds": retry_after,
                        }
                    ),
                    429,
                )
                resp.headers["Retry-After"] = str(retry_after)
                for k, v in g.rate_limit_headers.items():
                    resp.headers[k] = v
                return resp
        return None

    @app.after_request
    def _security_after_request(response: Response) -> Response:
        rate_headers = getattr(g, "rate_limit_headers", None)
        if rate_headers:
            for k, v in rate_headers.items():
                response.headers.setdefault(k, v)
        return apply_security_headers(response)

    app.jinja_env.filters["diff_lines"] = format_diff_lines

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": app.config["APP_NAME"],
            "app_version": app.config["APP_VERSION"],
            "csrf_token": get_csrf_token(),
            "csp_nonce": getattr(g, "csp_nonce", ""),
            "glossary": GLOSSARY,
            "nav_labs": [
                {"id": lab["id"], "short_title": lab["short_title"], "order": lab["order"]}
                for lab in LABS
            ],
        }

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(429)
    @app.errorhandler(500)
    def handle_error(err: Any) -> Any:
        code = getattr(err, "code", 500)
        message = getattr(err, "description", "Unexpected error")
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": message, "status": code}), code
        return render_template("error.html", code=code, message=message), code

    # ------------------------------------------------------------------
    # Health & Favicon endpoints
    # ------------------------------------------------------------------
    @app.get("/healthz")
    def healthz() -> Response:
        return jsonify({"status": "ok", "service": "securelab", "local_lab_mode": bool(app.config["LOCAL_LAB_MODE"])})

    @app.get("/favicon.ico")
    def favicon_ico() -> Response:
        return Response(status=204)

    # ------------------------------------------------------------------
    # Page Routes
    # ------------------------------------------------------------------
    @app.get("/")
    def dashboard() -> str:
        db = get_db()
        progress_map = {
            r["lab_id"]: dict(r)
            for r in db.execute("SELECT * FROM lab_progress").fetchall()
        }
        labs_view = []
        completed_labs = 0
        for lab in LABS:
            p = progress_map.get(lab["id"], {})
            steps = sum(1 for k in ("explored_before", "verified_after", "quiz_passed") if p.get(k))
            is_done = bool(p.get("completed"))
            if is_done:
                completed_labs += 1
            labs_view.append({**lab, "progress": p, "steps_done": steps, "completed": is_done})

        assessment = build_live_assessment(db)
        latest_test = get_latest_test_run(db)
        badges = compute_badges(progress_map, latest_test)
        earned_badges = sum(1 for b in badges if b["earned"])
        activities = [
            dict(r)
            for r in db.execute(
                "SELECT category, lab_id, title, detail, severity, created_at FROM activity_log ORDER BY id DESC LIMIT 10"
            ).fetchall()
        ]
        return render_template(
            "dashboard.html",
            active_page="dashboard",
            labs=labs_view,
            completed_labs=completed_labs,
            total_labs=len(LABS),
            assessment=assessment,
            latest_test=latest_test,
            badges=badges,
            earned_badges=earned_badges,
            total_badges=len(badges),
            activities=activities,
        )

    @app.get("/labs/<lab_id>")
    def lab_detail(lab_id: str) -> str:
        lab = get_public_lab(lab_id)
        if not lab:
            abort(404, description="Security lab module not found.")
        db = get_db()
        row = db.execute("SELECT * FROM lab_progress WHERE lab_id = ?", (lab_id,)).fetchone()
        if row is None:
            update_lab_progress(db, lab_id)
            row = db.execute("SELECT * FROM lab_progress WHERE lab_id = ?", (lab_id,)).fetchone()
        progress = dict(row)
        context: dict[str, Any] = {
            "active_page": f"lab:{lab_id}",
            "lab": lab,
            "progress": progress,
            "prev_lab": LABS[lab["order"] - 2] if lab["order"] > 1 else None,
            "next_lab": LABS[lab["order"]] if lab["order"] < len(LABS) else None,
        }
        if lab_id == "auth-security":
            context["auth_status"] = auth_lab.get_auth_status(db)
        elif lab_id == "access-control":
            context["access_overview"] = access_lab.list_access_overview(db, "alice")
        elif lab_id == "input-validation":
            context["sample_payloads"] = validation_lab.SAMPLE_PAYLOADS
        elif lab_id == "session-management":
            context["session_overview"] = session_lab.get_session_overview(db)
        elif lab_id == "sql-queries":
            context["sample_queries"] = sql_lab.SAMPLE_QUERIES
            context["allowed_sorts"] = list(sql_lab.ALLOWED_SORT_COLUMNS.keys())
        elif lab_id == "security-headers":
            context["header_presets"] = headers_lab.get_header_presets()
            context["live_audit"] = audit_headers(
                dict(HARDENED_HEADERS, **{"Cache-Control": "no-store", "Server": "SecureLab"})
            )
        elif lab_id == "csrf-protection":
            context["csrf_overview"] = csrf_lab.get_csrf_overview(_get_lab_csrf_demo_token())
        elif lab_id == "file-uploads":
            context["upload_overview"] = upload_lab.get_upload_overview()
        return render_template("lab_detail.html", **context)

    @app.get("/compare")
    def compare_page() -> str:
        return render_template("compare.html", active_page="compare", labs=LABS)

    @app.get("/tests")
    def tests_page() -> str:
        db = get_db()
        return render_template(
            "tests.html",
            active_page="tests",
            suite_labels=SUITE_LABELS,
            latest_run=get_latest_test_run(db),
            history=get_test_history(db),
        )

    @app.get("/reports")
    def reports_page() -> str:
        db = get_db()
        return render_template(
            "reports.html",
            active_page="reports",
            assessment=build_live_assessment(db),
            snapshots=list_report_snapshots(db),
        )

    # ------------------------------------------------------------------
    # Platform Progress, Reset & Quiz APIs
    # ------------------------------------------------------------------
    @app.get("/api/dashboard/summary")
    def api_dashboard_summary() -> Response:
        return jsonify(build_live_assessment(get_db()))

    @app.post("/api/reset")
    def api_reset_lab() -> Response:
        _require_csrf()
        reset_lab_data(Path(app.config["DATABASE_PATH"]))
        return jsonify({"ok": True, "message": "Isolated sandbox database reset to clean initial seed state."})

    @app.post("/api/labs/<lab_id>/progress")
    def api_mark_progress(lab_id: str) -> Response:
        _require_csrf()
        if lab_id not in LAB_BY_ID:
            abort(404, description="Unknown lab module.")
        body = _json_body()
        db = get_db()
        updated = update_lab_progress(
            db,
            lab_id,
            explored_before=bool(body.get("explored_before")) if "explored_before" in body else None,
            verified_after=bool(body.get("verified_after")) if "verified_after" in body else None,
        )
        return jsonify({"ok": True, "progress": updated})

    @app.post("/api/labs/<lab_id>/quiz")
    def api_submit_quiz(lab_id: str) -> Response:
        _require_csrf()
        if lab_id not in LAB_BY_ID:
            abort(404, description="Unknown lab module.")
        body = _json_body()
        raw_answers = body.get("answers", {})
        if not isinstance(raw_answers, dict):
            return jsonify({"ok": False, "error": "Answers must be an object."}), 400
        answers = {}
        for k, v in raw_answers.items():
            try:
                answers[str(k)] = int(v)
            except (TypeError, ValueError):
                answers[str(k)] = -1

        result = grade_quiz(lab_id, answers)
        db = get_db()
        progress = update_lab_progress(
            db,
            lab_id,
            quiz_passed=result["passed"],
            quiz_score=result["score"],
            increment_attempt=True,
        )
        log_activity(
            db,
            "quiz",
            lab_id,
            f"Completed quiz: {LAB_BY_ID[lab_id]['short_title']}",
            f"Scored {result['correct']}/{result['total']} ({result['score']}%).",
            severity="success" if result["passed"] else "info",
        )
        db.commit()
        return jsonify({"ok": True, "quiz": result, "progress": progress})

    # ------------------------------------------------------------------
    # Lab 1: Authentication Security APIs
    # ------------------------------------------------------------------
    @app.get("/api/labs/auth-security/status")
    def api_auth_status() -> Response:
        return jsonify(auth_lab.get_auth_status(get_db()))

    @app.post("/api/labs/auth-security/login")
    def api_auth_login() -> tuple[Response, int]:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        db = get_db()
        payload, code = auth_lab.simulate_login(
            db, str(body.get("username", "")), str(body.get("password", "")), mode
        )
        update_lab_progress(
            db,
            "auth-security",
            explored_before=True if mode == "before" else None,
            verified_after=True if mode == "after" else None,
        )
        return jsonify(payload), code

    @app.post("/api/labs/auth-security/password-check")
    def api_auth_password_check() -> Response:
        _require_csrf()
        body = _json_body()
        return jsonify(auth_lab.evaluate_password(str(body.get("password", ""))))

    @app.post("/api/labs/auth-security/reset-lockouts")
    def api_auth_reset_lockouts() -> Response:
        _require_csrf()
        auth_lab.reset_lockouts(get_db())
        return jsonify({"ok": True, "message": "Lockout counters cleared."})

    # ------------------------------------------------------------------
    # Lab 2: Access Control APIs
    # ------------------------------------------------------------------
    @app.get("/api/labs/access-control/overview")
    def api_access_overview() -> Response:
        return jsonify(access_lab.list_access_overview(get_db(), request.args.get("actor", "alice")))

    @app.post("/api/labs/access-control/document")
    def api_access_document() -> tuple[Response, int]:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        actor = str(body.get("actor", "alice"))
        try:
            doc_id = int(body.get("doc_id", 1))
        except (ValueError, TypeError):
            return jsonify({"ok": False, "error": "doc_id must be an integer."}), 400
        db = get_db()
        payload, code = access_lab.fetch_document(db, actor, doc_id, mode)
        update_lab_progress(
            db,
            "access-control",
            explored_before=True if mode == "before" else None,
            verified_after=True if mode == "after" else None,
        )
        return jsonify(payload), code

    @app.post("/api/labs/access-control/admin-action")
    def api_access_admin_action() -> tuple[Response, int]:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        db = get_db()
        payload, code = access_lab.attempt_admin_action(
            db,
            str(body.get("actor", "alice")),
            str(body.get("claimed_role", "")),
            mode,
        )
        update_lab_progress(
            db,
            "access-control",
            explored_before=True if mode == "before" else None,
            verified_after=True if mode == "after" else None,
        )
        return jsonify(payload), code

    # ------------------------------------------------------------------
    # Lab 3: Input Validation & Encoding APIs
    # ------------------------------------------------------------------
    @app.post("/api/labs/input-validation/test")
    def api_validation_test() -> tuple[Response, int]:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        payload_data = body.get("payload", body)
        if not isinstance(payload_data, dict):
            return jsonify({"ok": False, "error": "Invalid payload object."}), 400
        db = get_db()
        res, code = validation_lab.evaluate_input(db, payload_data, mode)
        update_lab_progress(
            db,
            "input-validation",
            explored_before=True if mode == "before" else None,
            verified_after=True if mode == "after" else None,
        )
        return jsonify(res), code

    # ------------------------------------------------------------------
    # Lab 4: Secure Session Management APIs
    # ------------------------------------------------------------------
    @app.get("/api/labs/session-management/overview")
    def api_session_overview() -> Response:
        return jsonify(session_lab.get_session_overview(get_db()))

    @app.post("/api/labs/session-management/preauth")
    def api_session_preauth() -> Response:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        return jsonify(session_lab.issue_preauth_session(get_db(), mode))

    @app.post("/api/labs/session-management/login")
    def api_session_login() -> Response:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        db = get_db()
        res = session_lab.login_with_session(
            db,
            str(body.get("username", "alice")),
            mode,
            str(body.get("existing_token", "")) or None,
        )
        if res.get("ok"):
            update_lab_progress(
                db,
                "session-management",
                explored_before=True if mode == "before" else None,
                verified_after=True if mode == "after" else None,
            )
        return jsonify(res)

    @app.post("/api/labs/session-management/validate")
    def api_session_validate() -> tuple[Response, int]:
        _require_csrf()
        body = _json_body()
        try:
            idle_mins = max(0, min(int(body.get("simulate_idle_minutes", 0)), 1440))
        except (ValueError, TypeError):
            idle_mins = 0
        res, code = session_lab.validate_session_token(
            get_db(),
            str(body.get("token", "")),
            simulate_idle_minutes=idle_mins,
            submitted_csrf=body.get("csrf_token"),
            require_csrf=bool(body.get("require_csrf", False)),
        )
        return jsonify(res), code

    @app.post("/api/labs/session-management/logout")
    def api_session_logout() -> Response:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        return jsonify(session_lab.logout_session(get_db(), str(body.get("token", "")), mode))

    # ------------------------------------------------------------------
    # Lab 5: Secure Database Queries APIs
    # ------------------------------------------------------------------
    @app.post("/api/labs/sql-queries/search")
    def api_sql_search() -> tuple[Response, int]:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        db = get_db()
        res, code = sql_lab.run_catalog_query(
            db,
            str(body.get("term", "")),
            str(body.get("sort", "name")),
            str(body.get("direction", "asc")),
            mode,
        )
        update_lab_progress(
            db,
            "sql-queries",
            explored_before=True if mode == "before" else None,
            verified_after=True if mode == "after" else None,
        )
        return jsonify(res), code

    # ------------------------------------------------------------------
    # Lab 6: Security Headers APIs
    # ------------------------------------------------------------------
    @app.get("/api/labs/security-headers/probe")
    def api_headers_probe() -> Response:
        mode = "before" if request.args.get("mode") == "before" else "after"
        if mode == "before":
            g.skip_default_security_headers = True
            resp = make_response(jsonify({"ok": True, "mode": "before", "note": "Unconfigured baseline response headers."}))
            resp.headers["Server"] = "Werkzeug/3.1.9 Python/3.12.16"
            return resp
        return jsonify({"ok": True, "mode": "after", "note": "Hardened SecureLab response headers active."})

    @app.post("/api/labs/security-headers/audit")
    def api_headers_audit() -> Response:
        _require_csrf()
        body = _json_body()
        mode = str(body.get("mode", "after"))
        db = get_db()
        if mode == "before":
            result = audit_headers(headers_lab.INSECURE_PROBE_HEADERS)
            update_lab_progress(db, "security-headers", explored_before=True)
            log_activity(db, "lab", "security-headers", "Audited unhardened baseline headers", f"Score {result['score']}/100 ({result['grade']}).", severity="warning")
            db.commit()
            return jsonify({"ok": True, "mode": "before", "audit": result})
        if mode == "custom":
            enabled = body.get("enabled_headers", {})
            custom_csp = str(body.get("custom_csp", "")) or None
            result = headers_lab.audit_policy_selection(enabled if isinstance(enabled, dict) else {}, custom_csp)
            if result["score"] >= 88:
                update_lab_progress(db, "security-headers", verified_after=True)
            return jsonify({"ok": True, "mode": "custom", "audit": result})

        result = audit_headers(dict(HARDENED_HEADERS, **{"Cache-Control": "no-store", "Server": "SecureLab"}))
        update_lab_progress(db, "security-headers", verified_after=True)
        log_activity(db, "lab", "security-headers", "Verified hardened header policy", f"Score {result['score']}/100 ({result['grade']}).", severity="success")
        db.commit()
        return jsonify({"ok": True, "mode": "after", "audit": result})

    # ------------------------------------------------------------------
    # Lab 7: CSRF Protection APIs
    # ------------------------------------------------------------------
    @app.post("/api/labs/csrf-protection/transfer")
    def api_csrf_transfer() -> tuple[Response, int]:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        expected = _get_lab_csrf_demo_token()
        token_flag = body.get("include_token", False)
        submitted = expected if token_flag is True else ("wrong-token-value" if token_flag == "wrong" else None)
        try:
            amount = int(body.get("amount", 100))
        except (ValueError, TypeError):
            amount = 100
        db = get_db()
        res, code = csrf_lab.simulate_transfer(
            db,
            expected_token=expected,
            submitted_token=submitted,
            origin=str(body.get("origin", "https://evil-promo.example")),
            sec_fetch_site=str(body.get("sec_fetch_site", "cross-site")),
            samesite_cookie_mode=str(body.get("samesite_cookie_mode", "Lax")),
            amount=amount,
            recipient=str(body.get("recipient", "attacker-acct")),
            mode=mode,
        )
        update_lab_progress(
            db,
            "csrf-protection",
            explored_before=True if mode == "before" else None,
            verified_after=True if mode == "after" else None,
        )
        return jsonify(res), code

    # ------------------------------------------------------------------
    # Lab 8: Safe File Upload APIs
    # ------------------------------------------------------------------
    @app.post("/api/labs/file-uploads/simulate")
    def api_upload_simulate() -> tuple[Response, int]:
        _require_csrf()
        body = _json_body()
        mode = "before" if body.get("mode") == "before" else "after"
        db = get_db()
        res, code = upload_lab.simulate_upload(
            db,
            filename=str(body.get("filename", "sample.txt")),
            claimed_mime=str(body.get("claimed_mime", "text/plain")),
            content_kind=str(body.get("content_kind", "plain_text")),
            size_bytes=body.get("size_bytes", 1024),
            mode=mode,
        )
        update_lab_progress(
            db,
            "file-uploads",
            explored_before=True if mode == "before" else None,
            verified_after=True if mode == "after" else None,
        )
        return jsonify(res), code

    # ------------------------------------------------------------------
    # Automated Regression Tests (Batch + Live SSE Stream) & Reports
    # ------------------------------------------------------------------
    @app.post("/api/tests/run")
    def api_run_tests() -> Response:
        _require_csrf()
        body = _json_body()
        scope = str(body.get("scope", "all"))
        summary = run_regression_suite(get_db(), scope)
        return jsonify({"ok": True, "run": summary})

    @app.get("/api/tests/stream")
    def api_stream_tests() -> Response:
        scope = request.args.get("scope", "all")
        db_path = Path(app.config["DATABASE_PATH"])
        resp = Response(
            stream_with_context(stream_regression_suite(db_path, scope)),
            mimetype="text/event-stream",
        )
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Accel-Buffering"] = "no"
        return resp

    @app.get("/api/tests/latest")
    def api_latest_tests() -> Response:
        return jsonify({"ok": True, "run": get_latest_test_run(get_db())})

    @app.post("/api/reports/generate")
    def api_generate_report() -> Response:
        _require_csrf()
        body = _json_body()
        snapshot = save_report_snapshot(get_db(), body.get("title"))
        return jsonify({"ok": True, "report": snapshot})

    @app.get("/api/reports/<int:report_id>/export")
    def api_export_report(report_id: int) -> Response:
        fmt = request.args.get("format", "markdown").lower()
        report = get_report_snapshot(get_db(), report_id)
        if not report:
            abort(404, description="Report snapshot not found.")
        if fmt == "json":
            resp = make_response(jsonify(report))
            resp.headers["Content-Disposition"] = f'attachment; filename="securelab-report-{report_id}.json"'
            return resp
        md = render_report_markdown(report)
        resp = make_response(md)
        resp.mimetype = "text/markdown; charset=utf-8"
        resp.headers["Content-Disposition"] = f'attachment; filename="securelab-report-{report_id}.md"'
        return resp

    @app.get("/api/reports/live/export")
    def api_export_live_report() -> Response:
        fmt = request.args.get("format", "markdown").lower()
        report = build_live_assessment(get_db())
        report["title"] = "SecureLab Live Security Assessment"
        if fmt == "json":
            resp = make_response(jsonify(report))
            resp.headers["Content-Disposition"] = 'attachment; filename="securelab-live-report.json"'
            return resp
        md = render_report_markdown(report)
        resp = make_response(md)
        resp.mimetype = "text/markdown; charset=utf-8"
        resp.headers["Content-Disposition"] = 'attachment; filename="securelab-live-report.md"'
        return resp

    return app
