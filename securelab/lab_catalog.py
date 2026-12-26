"""Catalog of SecureLab modules, code comparisons, remediation guides, and quizzes."""

from __future__ import annotations

from typing import Any

LABS: list[dict[str, Any]] = [
    {
        "id": "auth-security",
        "order": 1,
        "title": "Authentication Security",
        "short_title": "Authentication",
        "category": "Identity & Access",
        "difficulty": "Beginner",
        "minutes": 15,
        "cwe": "CWE-287 / CWE-307",
        "owasp": "A07:2021 Identification & Auth Failures",
        "summary": "Replace fast unsalted digests, user enumeration, and unlimited retries with adaptive salted hashing, constant-time checks, generic errors, and lockout controls.",
        "objectives": [
            "Differentiate salted adaptive hashing from fast unsalted digests",
            "Eliminate username enumeration in authentication error responses",
            "Apply progressive account throttling against automated guessing",
            "Enforce strong password length and complexity policies",
        ],
        "before_code": """# BEFORE (Vulnerable)
def login_insecure(db, username, password):
    user = db.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    if not user:
        return {"error": "Username not found"}, 404  # Enumeration leak
    digest = hashlib.sha256(password.encode()).hexdigest()
    if digest == user["weak_digest"]:  # Fast unsalted hash + non-constant compare
        return {"status": "ok", "user": username}, 200
    return {"error": "Incorrect password for user"}, 401  # Confirms user exists""",
        "after_code": """# AFTER (Remediated)
DUMMY_HASH = generate_password_hash("dummy-timing-equalizer")

def login_secure(db, username, password):
    if is_locked_out(db, username):
        return {"error": "Too many attempts. Try again later."}, 429
    user = db.execute(
        "SELECT id, username, role, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    stored = user["password_hash"] if user else DUMMY_HASH
    ok = check_password_hash(stored, password)  # Salted scrypt + constant-time
    if not user or not ok:
        record_failure(db, username)
        return {"error": "Invalid credentials."}, 401  # Uniform failure message
    reset_failures(db, username)
    return {"status": "ok", "user": user["username"]}, 200""",
        "why_vulnerable": "Unsalted fast hashes can be reversed quickly if leaked, distinct error messages reveal valid accounts, and missing throttling allows unbounded guessing.",
        "how_fixed": "Uses per-user salted adaptive hashing, performs a dummy hash verification when an account is absent, returns uniform failure messages, and enforces lockout after repeated failures.",
        "controls": [
            "Salted adaptive password hashing (scrypt / Argon2 / bcrypt)",
            "Uniform generic authentication error messages",
            "Per-account and per-IP rate limiting with lockout window",
            "Strong password policy check on signup and rotation",
        ],
        "quiz": [
            {
                "id": "q1",
                "prompt": "Why should login endpoints return the same error message for an unknown username and a wrong password?",
                "options": [
                    "To prevent attackers from enumerating which accounts exist",
                    "To reduce SQLite database query latency",
                    "To satisfy HTTP caching specifications",
                    "To avoid issuing TLS certificates",
                ],
                "correct_index": 0,
                "explanation": "Distinct responses confirm whether a username is registered, enabling targeted password guessing and phishing.",
            },
            {
                "id": "q2",
                "prompt": "Which property makes scrypt/Argon2 preferable to raw SHA-256 for password storage?",
                "options": [
                    "They produce shorter output strings",
                    "They are reversible for password recovery",
                    "They combine unique random salts with tunable memory/CPU cost",
                    "They bypass the need for HTTPS",
                ],
                "correct_index": 2,
                "explanation": "Adaptive password hashing slows down offline cracking dramatically and uses per-user salts to defeat precomputed lookup tables.",
            },
        ],
    },
    {
        "id": "access-control",
        "order": 2,
        "title": "Access-Control Design",
        "short_title": "Access Control",
        "category": "Authorization",
        "difficulty": "Intermediate",
        "minutes": 20,
        "cwe": "CWE-639 / CWE-862",
        "owasp": "A01:2021 Broken Access Control",
        "summary": "Eliminate insecure direct object references (IDOR), missing role checks, and client-trusted role elevation using deny-by-default server-side authorization.",
        "objectives": [
            "Enforce explicit object ownership checks on every record fetch",
            "Apply deny-by-default Role-Based Access Control (RBAC)",
            "Prevent mass assignment of privileged fields like role or owner_id",
            "Audit denied authorization decisions for security monitoring",
        ],
        "before_code": """# BEFORE (Vulnerable)
@app.get("/api/documents/<int:doc_id>")
def get_doc_insecure(doc_id):
    # No ownership or role check — any signed-in user can read any ID
    doc = db.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    return dict(doc), 200

@app.post("/api/admin/rotate-key")
def admin_action_insecure():
    # Trusts client-supplied role claim instead of server session
    role = request.json.get("role", "viewer")
    if role != "admin":
        return {"error": "Forbidden"}, 403
    return {"status": "rotated"}, 200""",
        "after_code": """# AFTER (Remediated)
def can_read_document(actor, doc):
    if actor["role"] == "admin":
        return True
    if doc["classification"] == "public":
        return True
    return doc["owner_id"] == actor["id"]

@app.get("/api/documents/<int:doc_id>")
def get_doc_secure(doc_id):
    actor = require_session_user()
    doc = db.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if not doc or not can_read_document(actor, doc):
        audit_denied(actor["username"], "document_read", doc_id)
        return {"error": "Forbidden or not found."}, 403
    return serialize_document(doc), 200""",
        "why_vulnerable": "Fetching records purely by client-supplied ID exposes other users' private data (IDOR), and reading role claims from the request body allows trivial privilege escalation.",
        "how_fixed": "Every request resolves identity from the server-side session, enforces an explicit owner/role policy matrix, ignores client-supplied privilege fields, and logs denied attempts.",
        "controls": [
            "Deny-by-default RBAC helper evaluated on the server",
            "Explicit resource ownership check on every object endpoint",
            "Field allowlisting to prevent mass-assignment escalation",
            "Structured audit logging for authorization denials",
        ],
        "quiz": [
            {
                "id": "q1",
                "prompt": "What is the primary root cause of an Insecure Direct Object Reference (IDOR)?",
                "options": [
                    "Using integer primary keys instead of UUIDs alone",
                    "Missing server-side authorization checking whether the caller may access the requested object",
                    "Compressing JSON responses with gzip",
                    "Enabling Content-Security-Policy headers",
                ],
                "correct_index": 1,
                "explanation": "Unpredictable IDs add defense-in-depth, but true prevention requires verifying ownership or role permissions on the server for every request.",
            },
            {
                "id": "q2",
                "prompt": "Where should a user's role be read from when authorizing an admin endpoint?",
                "options": [
                    "A hidden HTML form input",
                    "A JSON field sent by the browser",
                    "Server-side authenticated session or database state",
                    "A URL query parameter such as ?role=admin",
                ],
                "correct_index": 2,
                "explanation": "Client-controlled inputs can be modified freely. Authorization decisions must rely on trusted server-side state.",
            },
        ],
    },
    {
        "id": "input-validation",
        "order": 3,
        "title": "Input Validation & Encoding",
        "short_title": "Input Validation",
        "category": "Data Integrity",
        "difficulty": "Beginner",
        "minutes": 15,
        "cwe": "CWE-20 / CWE-79",
        "owasp": "A03:2021 Injection",
        "summary": "Validate untrusted inputs against strict allowlist schemas on the server and neutralize special characters using context-aware output encoding.",
        "objectives": [
            "Prefer strict allowlist validation over brittle blocklists",
            "Validate data types, lengths, ranges, and URL schemes",
            "Distinguish input validation from output encoding",
            "Use safe DOM text APIs and auto-escaped templates to prevent XSS",
        ],
        "before_code": """# BEFORE (Vulnerable)
def save_profile_insecure(payload):
    # No schema, length, integer bound, or URL scheme checks
    username = payload.get("username", "")
    website = payload.get("website", "")  # Could accept unsafe URI schemes
    comment = payload.get("comment", "")
    # Raw interpolation risks injecting active HTML into the page
    rendered = f"<p><b>{username}</b>: {comment}</p>"
    return {"rendered_html": rendered, "website": website}""",
        "after_code": """# AFTER (Remediated)
def save_profile_secure(payload):
    result = validate_profile_payload(payload)  # Regex, range, scheme allowlist
    if not result["valid"]:
        return {"errors": result["errors"]}, 400
    data = result["cleaned"]
    # Context-aware escaping ensures data is never interpreted as markup
    safe_username = escape(data["username"])
    safe_comment = escape(data["comment"])
    return {
        "username": data["username"],
        "website": data["website"],  # Verified https:// only
        "rendered_html": f"<p><b>{safe_username}</b>: {safe_comment}</p>",
    }, 200""",
        "why_vulnerable": "Accepting arbitrary strings, unsafe URI schemes, and unbounded numbers corrupts state, while inserting unescaped text into HTML allows cross-site scripting (XSS).",
        "how_fixed": "Server-side schema validation enforces format, bounds, and https-only URLs. Output encoding converts markup metacharacters into inert text before rendering.",
        "controls": [
            "Allowlist regex and format checks on server boundaries",
            "Integer range and type checking (rejecting booleans/strings)",
            "Strict https:// URL scheme verification",
            "Contextual HTML escaping and safe DOM textContent rendering",
        ],
        "quiz": [
            {
                "id": "q1",
                "prompt": "Why is allowlist validation stronger than blocklist filtering?",
                "options": [
                    "Blocklists are impossible to store in SQLite",
                    "Allowlists define the exact small set of acceptable values instead of chasing endless bypass variants",
                    "Allowlists eliminate the need for output encoding",
                    "Blocklists only work on GET requests",
                ],
                "correct_index": 1,
                "explanation": "Attackers routinely bypass blocklists with alternate encodings or syntax. Defining what is explicitly valid is much easier to verify.",
            },
            {
                "id": "q2",
                "prompt": "Which DOM property safely inserts untrusted plain text in JavaScript without parsing HTML tags?",
                "options": [
                    "element.innerHTML",
                    "document.write()",
                    "element.textContent",
                    "element.outerHTML",
                ],
                "correct_index": 2,
                "explanation": "textContent treats the value strictly as character data rather than HTML markup, neutralizing script injection.",
            },
        ],
    },
    {
        "id": "session-management",
        "order": 4,
        "title": "Secure Session Management",
        "short_title": "Session Security",
        "category": "Session Lifecycle",
        "difficulty": "Intermediate",
        "minutes": 20,
        "cwe": "CWE-384 / CWE-613 / CWE-614",
        "owasp": "A07:2021 Identification & Auth Failures",
        "summary": "Harden the full session lifecycle: CSPRNG tokens stored hashed server-side, rotation on login, idle/absolute timeouts, revocation on logout, CSRF protection, and strict cookie attributes.",
        "objectives": [
            "Prevent session fixation by regenerating session IDs after login",
            "Store hashed session tokens server-side for instant revocation",
            "Configure HttpOnly, SameSite, and Secure cookie attributes",
            "Bind anti-CSRF tokens to authenticated sessions",
        ],
        "before_code": """# BEFORE (Vulnerable)
def issue_session_insecure(username):
    sid = f"sid-{username}-1234"  # Predictable token
    # Missing rotation on login (fixation risk), no expiry, no revocation
    resp.set_cookie("session", sid, httponly=False, samesite=None, secure=False)
    return sid

def logout_insecure():
    # Only deletes browser cookie; stolen token remains valid on server!
    resp.delete_cookie("session")""",
        "after_code": """# AFTER (Remediated)
def rotate_session_secure(db, username, role, old_token=None):
    if old_token:
        revoke_token_hash(db, sha256(old_token))  # Kill pre-auth token
    raw_token = secrets.token_urlsafe(32)  # 256-bit CSPRNG entropy
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    csrf_token = secrets.token_urlsafe(32)
    store_session(db, token_hash, username, role, csrf_token,
                  idle_timeout=900, absolute_ttl=28800)
    resp.set_cookie("securelab_sid", raw_token, httponly=True,
                    samesite="Lax", secure=is_https)
    return raw_token, csrf_token""",
        "why_vulnerable": "Predictable IDs allow impersonation, reusing pre-login tokens enables session fixation, weak cookie flags expose tokens to script theft/CSRF, and missing server revocation keeps logged-out sessions alive.",
        "how_fixed": "Uses 256-bit CSPRNG tokens stored as SHA-256 digests in SQLite, rotates on authentication, enforces idle and absolute expiration, revokes server-side on logout, and pairs state-changing routes with CSRF tokens.",
        "controls": [
            "High-entropy CSPRNG session identifiers (secrets.token_urlsafe)",
            "Session ID regeneration on login and privilege changes",
            "HttpOnly, SameSite=Lax, and Secure (on HTTPS) cookie flags",
            "Server-side idle timeout, absolute TTL, and logout invalidation",
        ],
        "quiz": [
            {
                "id": "q1",
                "prompt": "Which cookie attribute blocks client-side JavaScript from reading the session cookie via document.cookie?",
                "options": ["SameSite", "HttpOnly", "Max-Age", "Path"],
                "correct_index": 1,
                "explanation": "HttpOnly instructs browsers to exclude the cookie from the DOM document.cookie API, limiting exposure if an XSS bug occurs.",
            },
            {
                "id": "q2",
                "prompt": "How do you eliminate session fixation attacks during authentication?",
                "options": [
                    "Accept the session ID passed in the URL query string",
                    "Keep the anonymous cookie value unchanged forever",
                    "Invalidate the pre-auth token and issue a fresh session ID upon login",
                    "Store the password inside the cookie value",
                ],
                "correct_index": 2,
                "explanation": "Rotating the token upon login guarantees that any pre-authentication token planted by an attacker becomes useless.",
            },
        ],
    },
    {
        "id": "sql-queries",
        "order": 5,
        "title": "Secure Database Queries",
        "short_title": "SQL Queries",
        "category": "Database Security",
        "difficulty": "Beginner",
        "minutes": 15,
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "summary": "Eliminate SQL injection by separating query structure from user data with parameterized statements, allowlisting dynamic sort identifiers, and applying least-privilege projections.",
        "objectives": [
            "Use parameterized queries so user data never alters SQL syntax",
            "Allowlist SQL identifiers (ORDER BY columns and directions)",
            "Avoid SELECT * to prevent accidental internal column leakage",
            "Enforce strict integer bounds for pagination limits",
        ],
        "before_code": """# BEFORE (Vulnerable)
def search_catalog_insecure(db, term, sort_col="name", direction="ASC"):
    # Direct interpolation merges untrusted data into executable SQL syntax
    sql = (
        f"SELECT * FROM catalog_items "
        f"WHERE name LIKE '%{term}%' "
        f"ORDER BY {sort_col} {direction}"
    )
    return db.execute(sql).fetchall()""",
        "after_code": """# AFTER (Remediated)
ALLOWED_SORT = {"name": "name", "price": "price_cents", "stock": "stock_qty"}
ALLOWED_DIR = {"asc": "ASC", "desc": "DESC"}

def search_catalog_secure(db, term, sort_col="name", direction="asc", limit=20):
    col = ALLOWED_SORT.get(sort_col, "name")
    order = ALLOWED_DIR.get(direction.lower(), "ASC")
    bounded_limit = max(1, min(int(limit), 50))
    sql = (
        "SELECT id, sku, name, category, price_cents, stock_qty, description "
        f"FROM catalog_items WHERE name LIKE ? ORDER BY {col} {order} LIMIT ?"
    )
    return db.execute(sql, (f"%{term}%", bounded_limit)).fetchall()""",
        "why_vulnerable": "Concatenating input directly into SQL allows special characters to break out of data literals and alter query logic, while SELECT * exposes internal cost columns.",
        "how_fixed": "Bound parameters keep values strictly typed as literals at the driver level, dynamic identifiers map through strict allowlists, and explicit column lists prevent over-exposure.",
        "controls": [
            "Parameterized queries (? placeholders) for all data values",
            "Strict allowlist mapping for ORDER BY / column identifiers",
            "Explicit minimal column projection (avoid SELECT *)",
            "Bounded pagination limits and read-only least-privilege DB roles",
        ],
        "quiz": [
            {
                "id": "q1",
                "prompt": "Why do parameterized queries prevent SQL injection?",
                "options": [
                    "They encrypt the entire SQLite database file",
                    "They separate the compiled SQL statement structure from bound data values",
                    "They strip all spaces from user input",
                    "They convert every query into a POST request",
                ],
                "correct_index": 1,
                "explanation": "The database engine treats bound parameters strictly as literal values, so embedded syntax cannot reshape the query plan.",
            },
            {
                "id": "q2",
                "prompt": "Because SQL engines do not allow parameter placeholders for column names in ORDER BY, how should dynamic sorting be implemented?",
                "options": [
                    "Escape single quotes around the column name",
                    "Pass the raw query parameter directly into the string",
                    "Map user input through a strict server-side allowlist dictionary",
                    "Disable database indexes",
                ],
                "correct_index": 2,
                "explanation": "Allowlist mapping ensures only known, safe identifiers ever enter the SQL statement.",
            },
        ],
    },
    {
        "id": "security-headers",
        "order": 6,
        "title": "Security Header Configuration",
        "short_title": "Security Headers",
        "category": "Browser Hardening",
        "difficulty": "Beginner",
        "minutes": 15,
        "cwe": "CWE-693 / CWE-1021",
        "owasp": "A05:2021 Security Misconfiguration",
        "summary": "Configure defense-in-depth HTTP response headers—CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, COOP/CORP, and Cache-Control—and verify them automatically.",
        "objectives": [
            "Understand how CSP constrains script, style, frame, and fetch origins",
            "Block clickjacking and MIME-sniffing with standard headers",
            "Prevent sensitive response caching and referrer URL leaks",
            "Audit live HTTP response headers in automated CI checks",
        ],
        "before_code": """# BEFORE (Vulnerable / Misconfigured)
@app.after_request
def minimal_headers(response):
    # Missing CSP, frame protection, nosniff, referrer & permissions policy
    # Default Server header leaks framework/version information
    return response""",
        "after_code": """# AFTER (Remediated)
@app.after_request
def apply_security_headers(response):
    response.headers.setdefault("Content-Security-Policy",
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers["Server"] = "SecureLab"
    return response""",
        "why_vulnerable": "Without browser-enforced response headers, a single injection flaw, iframe embed, MIME confusion, or shared cache hit escalates into a broader compromise.",
        "how_fixed": "A centralized Flask after_request hook applies a strict default policy on every response while minimizing version banners and adding no-store caching controls on sensitive data.",
        "controls": [
            "Strict Content-Security-Policy blocking unexpected scripts/frames",
            "X-Frame-Options: DENY and X-Content-Type-Options: nosniff",
            "Referrer-Policy, Permissions-Policy, COOP, and CORP isolation",
            "Cache-Control: no-store on dynamic authenticated responses",
        ],
        "quiz": [
            {
                "id": "q1",
                "prompt": "Which HTTP header restricts the origins allowed to load JavaScript and embed the page in frames?",
                "options": [
                    "Accept-Encoding",
                    "Content-Security-Policy",
                    "Content-Length",
                    "If-None-Match",
                ],
                "correct_index": 1,
                "explanation": "Content-Security-Policy lets the server declare trusted resource origins (e.g., script-src 'self') and frame-ancestors 'none'.",
            },
            {
                "id": "q2",
                "prompt": "What does X-Content-Type-Options: nosniff prevent?",
                "options": [
                    "Password reuse across sites",
                    "Browsers guessing and executing a file as a different MIME type than declared",
                    "Database deadlocks under heavy load",
                    "TLS handshake failures",
                ],
                "correct_index": 1,
                "explanation": "nosniff stops browsers from MIME-sniffing plain text or uploaded files into executable scripts or stylesheets.",
            },
        ],
    },
    {
        "id": "csrf-protection",
        "order": 7,
        "title": "CSRF Protection",
        "short_title": "CSRF Defense",
        "category": "Request Integrity",
        "difficulty": "Intermediate",
        "minutes": 15,
        "cwe": "CWE-352",
        "owasp": "A01:2021 Broken Access Control",
        "summary": "Stop forged cross-site state changes by combining SameSite cookies, Origin/Fetch Metadata checks, and constant-time synchronizer CSRF tokens.",
        "objectives": [
            "Explain how a malicious website triggers an unintended POST in a signed-in browser",
            "Validate session-bound CSRF tokens using constant-time hmac.compare_digest",
            "Enforce Origin and Sec-Fetch-Site allowlists as defense-in-depth",
            "Pair CSRF tokens with SameSite=Lax or Strict session cookies",
        ],
        "before_code": """# BEFORE (Vulnerable)
@app.post("/api/transfer")
def transfer_insecure():
    # Browser attaches session cookie automatically!
    # No CSRF token check, no Origin check, SameSite=None
    amount = int(request.json["amount"])
    send_funds(current_user(), request.json["recipient"], amount)
    return {"status": "transferred"}, 200""",
        "after_code": """# AFTER (Remediated)
@app.post("/api/transfer")
def transfer_secure():
    origin = request.headers.get("Origin", "")
    if origin not in TRUSTED_ORIGINS:
        return {"error": "Untrusted Origin"}, 403
    if request.headers.get("Sec-Fetch-Site") == "cross-site":
        return {"error": "Cross-site request blocked"}, 403
    submitted = request.headers.get("X-CSRF-Token", "")
    if not hmac.compare_digest(session["_csrf_token"], submitted):
        return {"error": "Invalid CSRF token"}, 403
    send_funds(current_user(), request.json["recipient"], int(request.json["amount"]))
    return {"status": "transferred"}, 200""",
        "why_vulnerable": "Browsers automatically send cookies with cross-site requests. Without a secret token or origin check, an attacker page can submit hidden requests pretending to be the logged-in user.",
        "how_fixed": "Combines three layers: SameSite=Lax cookies stop cross-site POST cookie attachment, Origin/Sec-Fetch-Site checks verify the caller site, and a secret session-bound CSRF token proves intent.",
        "controls": [
            "Constant-time synchronizer CSRF token check (hmac.compare_digest)",
            "SameSite=Lax or Strict cookie attribute",
            "Origin and Sec-Fetch-Site verification on mutations",
            "Never perform state changes on HTTP GET requests",
        ],
        "quiz": [
            {
                "id": "q1",
                "prompt": "Why can't an attacker's website easily guess a valid synchronizer CSRF token?",
                "options": [
                    "It is a high-entropy random secret bound to the user's session that other origins cannot read",
                    "It is written in uppercase letters",
                    "It is sent inside the URL query string of every public page",
                    "It only works on Mondays",
                ],
                "correct_index": 0,
                "explanation": "The browser Same-Origin Policy stops evil sites from reading the secret CSRF token from your app, so they cannot include the matching header.",
            },
            {
                "id": "q2",
                "prompt": "Which HTTP method should NEVER change account state like transferring money or deleting data?",
                "options": ["POST", "GET", "PUT", "DELETE"],
                "correct_index": 1,
                "explanation": "GET requests should be safe and read-only because browsers, prefetchers, and plain <img> tags can trigger them automatically.",
            },
        ],
    },
    {
        "id": "file-uploads",
        "order": 8,
        "title": "Safe File Upload Handling",
        "short_title": "File Uploads",
        "category": "Input & Storage Safety",
        "difficulty": "Intermediate",
        "minutes": 15,
        "cwe": "CWE-434 / CWE-22",
        "owasp": "A04:2021 Insecure Design",
        "summary": "Prevent path traversal, double-extension tricks, spoofed MIME types, and oversized uploads using strict allowlists, magic-byte inspection, UUID renaming, and safe download headers.",
        "objectives": [
            "Block path traversal characters ('../', slashes) and double extensions",
            "Inspect file magic bytes instead of trusting client MIME headers",
            "Enforce strict extension allowlists and maximum upload byte caps",
            "Rename saved files with random UUIDs and serve downloads as attachments",
        ],
        "before_code": """# BEFORE (Vulnerable)
@app.post("/api/upload")
def upload_insecure(file):
    # Trusts client filename (../ traversal!) and Content-Type header
    # No size cap, no extension allowlist, no magic-byte check
    path = f"/var/www/uploads/{file.filename}"
    file.save(path)  # Saved inside web root — may execute or overwrite files!
    return {"url": f"/uploads/{file.filename}"}, 200""",
        "after_code": """# AFTER (Remediated)
@app.post("/api/upload")
def upload_secure(file, size_bytes):
    name = os.path.basename(file.filename.replace("\\\\", "/"))
    if has_traversal(file.filename) or has_double_ext(name):
        return {"error": "Invalid filename"}, 400
    ext = Path(name).suffix.lower()
    if ext not in {".png", ".pdf", ".txt"} or size_bytes > 256 * 1024:
        return {"error": "Disallowed type or size"}, 400
    if not matches_magic_bytes(ext, file.read(16)):
        return {"error": "File signature mismatch"}, 400
    safe_key = f"{uuid.uuid4().hex}{ext}"  # Store outside web root
    save_isolated(safe_key, file)
    return {"key": safe_key, "disposition": "attachment"}, 200""",
        "why_vulnerable": "Trusting the original filename allows overwriting system files via '../' traversal, double extensions confuse servers, spoofed MIME headers sneak HTML/scripts past checks, and inline serving executes uploaded markup.",
        "how_fixed": "Strips directory paths, rejects double extensions, enforces a small extension allowlist and byte cap, inspects true magic bytes, renames files to random UUIDs outside web root, and serves them with Content-Disposition: attachment + nosniff.",
        "controls": [
            "Reject path separators, '..' traversal, and double extensions",
            "Strict extension allowlist plus real magic-byte verification",
            "Random UUID server-side filename stored outside the web root",
            "Serve downloads with Content-Disposition: attachment and nosniff",
        ],
        "quiz": [
            {
                "id": "q1",
                "prompt": "Why is checking the first few magic bytes better than trusting the browser's Content-Type header?",
                "options": [
                    "Magic bytes compress the file automatically",
                    "Attackers can type any fake Content-Type header, whereas magic bytes verify the actual file signature",
                    "Content-Type headers are only supported on Linux",
                    "Magic bytes remove all text inside PDFs",
                ],
                "correct_index": 1,
                "explanation": "Anyone can label an HTML script as 'image/png'. Checking the file header bytes (like PNG's 89 50 4E 47) catches disguised payloads.",
            },
            {
                "id": "q2",
                "prompt": "Why should servers rename uploaded files to a random UUID instead of keeping the user's filename?",
                "options": [
                    "To prevent filename collisions, path traversal, and weird shell/web characters",
                    "Because UUIDs make images higher resolution",
                    "So browsers always execute them as JavaScript",
                    "To disable file size limits",
                ],
                "correct_index": 0,
                "explanation": "Random UUID keys eliminate overwriting existing files, special-character exploits, and predictable direct URL guessing.",
            },
        ],
    },
]

LAB_HINTS: dict[str, str] = {
    "auth-security": "Think of a clubhouse password! Try logging in as 'ghost_user' first in Before (red), then switch to After (green) — notice how the safe guard gives the exact same polite answer so tricksters can't guess who belongs to the club!",
    "access-control": "Think of school lockers! Pick Alice (viewer) and try opening Document #5 (Admin's secret runbook). Red mode lets her peek — green mode checks her ID card and locks the door with 403 Forbidden.",
    "input-validation": "Think of a post office clerk checking letters! Click 'HTML / Script Tag' or 'Unsafe URI Scheme' and compare red vs green — the safe clerk rejects sneaky links and turns scary tags into harmless plain text.",
    "session-management": "Think of a theme-park wristband! Click step 1 (Pre-Auth), then step 2 (Login), then step 3 (Replay Old Token). In green mode, your old wristband stops working the moment you get a brand-new secret one!",
    "sql-queries": "Think of asking a librarian for a book! Try the trick input ' OR '1'='1 in red (it dumps all 8 books!) then switch to green (it treats the trick as just a weird book title and returns 0 rows!).",
    "security-headers": "Think of an invisible bike helmet! Audit the live response in red (tiny score!) then switch to green for a perfect 100/100 (Grade A+). Try 'Test Weak CSP' to see how loosening one rule lowers the score.",
    "csrf-protection": "Think of a fake permission slip signed by a prankster! Pick 'Forged Cross-Site Form' in red (the transfer goes through!) then switch to green — all three locks (Origin, SameSite, and Secret Token) stop it!",
    "file-uploads": "Think of checking a backpack at the school door! Try 'Double Extension + Spoof' or 'HTML Disguised as PNG' in red vs green to see how magic-byte inspection catches fake files wearing a disguise.",
}

GLOSSARY: dict[str, str] = {
    "CWE": "Common Weakness Enumeration — a numbered catalog of common software security bugs.",
    "OWASP": "Open Worldwide Application Security Project — the group behind the Top 10 web security risks.",
    "CSP": "Content Security Policy — browser rules listing which scripts, styles, and frames are allowed.",
    "CSRF": "Cross-Site Request Forgery — tricking your browser into sending a hidden request from another site.",
    "IDOR": "Insecure Direct Object Reference — peeking at someone else's record by changing an ID number.",
    "SQL": "Structured Query Language — the language websites use to ask databases for information.",
    "RBAC": "Role-Based Access Control — giving permissions based on a user's job (viewer, analyst, admin).",
    "XSS": "Cross-Site Scripting — sneaking fake HTML or JavaScript onto a webpage.",
    "HttpOnly": "A cookie lock that hides your session ID from JavaScript code in the browser.",
    "SameSite": "A cookie rule that stops other websites from attaching your cookie on cross-site forms.",
    "scrypt": "A slow, salted password-scrambling math formula that makes guessing leaked passwords super hard.",
}

BADGES: list[dict[str, str]] = [
    {"id": "auth-security", "icon": "🔐", "title": "Password Guardian", "desc": "Completed Authentication Security"},
    {"id": "access-control", "icon": "🗝️", "title": "IDOR Blocker", "desc": "Completed Access-Control Design"},
    {"id": "input-validation", "icon": "🧹", "title": "Input Cleaner", "desc": "Completed Input Validation"},
    {"id": "session-management", "icon": "🎟️", "title": "Wristband Keeper", "desc": "Completed Session Management"},
    {"id": "sql-queries", "icon": "📚", "title": "SQLi Tamer", "desc": "Completed Secure SQL Queries"},
    {"id": "security-headers", "icon": "🛡️", "title": "A+ Shield Master", "desc": "Completed Security Headers"},
    {"id": "csrf-protection", "icon": "✉️", "title": "CSRF Guard", "desc": "Completed CSRF Protection"},
    {"id": "file-uploads", "icon": "📦", "title": "Upload Inspector", "desc": "Completed Safe File Uploads"},
    {"id": "test-champion", "icon": "🤖", "title": "Test Champion", "desc": "Latest pytest run passed 100%"},
    {"id": "graduate", "icon": "🏆", "title": "Security Graduate", "desc": "Completed all 8 security labs"},
]

for _lab in LABS:
    _lab["hint"] = LAB_HINTS.get(_lab["id"], "Compare Before (red) and After (green) mode, then answer the quiz!")

LAB_BY_ID: dict[str, dict[str, Any]] = {lab["id"]: lab for lab in LABS}


def compute_badges(progress_map: dict[str, dict[str, Any]], latest_test: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Compute earned vs locked gamification badges for beginner motivation."""
    all_done = all(bool(progress_map.get(lab["id"], {}).get("completed")) for lab in LABS)
    tests_perfect = bool(latest_test and latest_test.get("total", 0) > 0 and latest_test.get("failed", 0) == 0)
    earned_list = []
    for badge in BADGES:
        bid = badge["id"]
        if bid == "test-champion":
            earned = tests_perfect
        elif bid == "graduate":
            earned = all_done
        else:
            earned = bool(progress_map.get(bid, {}).get("completed"))
        earned_list.append({**badge, "earned": earned})
    return earned_list


_VULN_LINE_MARKERS = ("#", "f\"", "SELECT *", "weak_digest", "httponly=False", "requested", "save(path)", "send_funds", "role =", "rendered =", "404", "Enumeration", "Missing", "No ownership", "Trusts client")
_SAFE_LINE_MARKERS = ("DUMMY_HASH", "is_locked_out", "check_password_hash", "can_read_document", "audit_denied", "validate_profile", "escape(", "secrets.token", "revoke_token", "httponly=True", "ALLOWED_SORT", "LIMIT ?", "setdefault", "hmac.compare_digest", "TRUSTED_ORIGINS", "Sec-Fetch-Site", "matches_magic_bytes", "uuid4", "attachment", "403")


def format_diff_lines(code: str, side: str) -> list[dict[str, Any]]:
    """Classify lines for offline, CDN-free red/green diff highlighting."""
    output = []
    for idx, line in enumerate(code.splitlines(), start=1):
        stripped = line.strip()
        kind = "ctx"
        marker = " "
        if side == "before":
            if stripped.startswith("# BEFORE"):
                kind, marker = "hdr", " "
            elif stripped and any(tok in line for tok in ("# ", "SELECT *", "weak_digest", "httponly=False", "f\"SELECT", "f\"<p>", "f\"/var/www", "f\"sid-", "request.json.get(\"role\"", "return dict(doc)", "delete_cookie", "return response", "send_funds(")):
                kind, marker = "del", "-"
        else:
            if stripped.startswith("# AFTER"):
                kind, marker = "hdr", " "
            elif stripped and any(tok in line for tok in _SAFE_LINE_MARKERS):
                kind, marker = "add", "+"
        output.append({"num": idx, "kind": kind, "marker": marker, "text": line})
    return output


def get_public_lab(lab_id: str) -> dict[str, Any] | None:
    """Return lab metadata with quiz answers stripped for client display."""
    lab = LAB_BY_ID.get(lab_id)
    if not lab:
        return None
    sanitized = dict(lab)
    sanitized["quiz"] = [
        {
            "id": q["id"],
            "prompt": q["prompt"],
            "options": q["options"],
        }
        for q in lab["quiz"]
    ]
    return sanitized


def grade_quiz(lab_id: str, answers: dict[str, int]) -> dict[str, Any]:
    """Grade a lab quiz submission server-side and return detailed feedback."""
    lab = LAB_BY_ID.get(lab_id)
    if not lab:
        raise ValueError(f"Unknown lab_id: {lab_id}")

    correct = 0
    results = []
    for q in lab["quiz"]:
        submitted = answers.get(q["id"])
        is_correct = isinstance(submitted, int) and submitted == q["correct_index"]
        if is_correct:
            correct += 1
        results.append(
            {
                "id": q["id"],
                "correct": is_correct,
                "explanation": q["explanation"],
            }
        )

    total = len(lab["quiz"])
    score = round((correct / total) * 100) if total else 0
    passed = correct == total
    return {
        "passed": passed,
        "correct": correct,
        "total": total,
        "score": score,
        "results": results,
    }
