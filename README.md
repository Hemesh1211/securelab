<p align="center">
  <img src="docs/screenshots/banner.svg" alt="SecureLab — Your Friendly, Safe Playground to Learn Website Security" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/Flask-3.1-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask 3.1" />
  <img src="https://img.shields.io/badge/SQLite-WAL_Safe-003B57?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
  <img src="https://img.shields.io/badge/Docker-Isolated_Non--Root-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/Tests-39%2F39_Passing-10B981?style=for-the-badge&logo=pytest&logoColor=white" alt="39 of 39 Tests Passing" />
  <img src="https://img.shields.io/badge/Header_Grade-A%2B_(100%2F100)-0EA5E9?style=for-the-badge" alt="Header Grade A+" />
  <img src="https://img.shields.io/badge/CSP-Nonce_Zero_Unsafe--Inline-8B5CF6?style=for-the-badge" alt="Strict Nonce CSP" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge" alt="MIT License" /></a>
</p>

<p align="center">
  <b>Learn how websites stay safe from tricksters — by testing bugs safely and fixing them yourself!</b><br/>
  Built with <b>Python</b>, <b>Flask</b>, <b>JavaScript</b>, <b>SQLite</b>, and <b>Docker</b>. Runs 100% safely on your own computer.
</p>

<p align="center">
  <a href="#-how-to-use-securelab-easy-5th-grade-guide"><b>How to Use (Easy Guide)</b></a> •
  <a href="#-real-app-screenshots"><b>Screenshots</b></a> •
  <a href="#-the-8-safety-missions"><b>8 Labs</b></a> •
  <a href="#-quick-start"><b>Quick Start</b></a> •
  <a href="#-whats-new-in-v11"><b>v1.1 Upgrades</b></a> •
  <a href="LICENSE"><b>License</b></a>
</p>

---

## 🌟 What Is SecureLab? (Explained Simply!)

Imagine a **toy castle** where you can practice locking the doors, checking visitor ID cards, and building strong walls — **without ever getting hurt or breaking a real house!**

That is **SecureLab**. Every website has secret rooms (passwords, private diaries, shopping lists). Bad guys try sneaky tricks to sneak inside. SecureLab lets you:

1. 🔴 **Press "Before (Vulnerable)"** — See how a weak lock breaks (safely inside a pretend practice box).
2. 🟢 **Press "After (Remediated)"** — Turn on the strong lock and watch the trick fail!
3. 🧠 **Take a tiny 2-question quiz** — Prove you learned why the fix works.
4. ✅ **Run the Robot Safety Check** — Press one button to stream **39 automatic tests** live as they check every lock!
5. 📄 **Save your Report Card** — Download your score as a nice file (`.md`, `.json`, or print as PDF).

> 🛡️ **Safety Promise:** SecureLab is **only for learning on your own computer** (`127.0.0.1`). It uses **fake practice names and fake data**, locks database demos inside a **throwaway pretend notebook**, and **never runs dangerous popup code**. Never test tricks on real websites without permission!

---

## 📸 Real App Screenshots

All screenshots below were captured directly from the live running SecureLab app.

### 1. Learning Progress Dashboard (Your Home Base)
See your big **Readiness Score ring**, your **8 lab cards**, your **Achievement Badges**, your **Robot Test score**, and your **A+ Shield Grade** all in one place!

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="SecureLab Learning Progress Dashboard showing readiness ring, regression tests, Grade A+ headers, and interactive lab cards" width="96%" />
</p>

<table>
  <tr>
    <td width="50%" align="center">
      <b>2. Lab 5 — SQL Queries (Safe Fix in Action)</b><br/>
      <img src="docs/screenshots/lab-sql.png" alt="SQL Queries Lab showing After Remediated mode neutralizing SQL injection" width="100%" /><br/>
      <sub>Even a sneaky input like <code>' OR '1'='1</code> gets safely treated as plain text — <b>0 rows leaked!</b></sub>
    </td>
    <td width="50%" align="center">
      <b>3. Lab 6 — Security Headers (Grade A+)</b><br/>
      <img src="docs/screenshots/lab-headers.png" alt="Security Headers Lab showing 100/100 Grade A+ live probe and Policy Builder" width="100%" /><br/>
      <sub>All 8 browser safety shields turned ON for a perfect <b>100/100 (A+)</b> score!</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <b>4. Before &amp; After Code Diffs</b><br/>
      <img src="docs/screenshots/compare.png" alt="Before and After remediation side-by-side red and green code comparisons" width="100%" /><br/>
      <sub>Red = weak code to avoid · Green = strong code to copy &amp; learn!</sub>
    </td>
    <td width="50%" align="center">
      <b>5. Automated Regression Tests (Live SSE Stream)</b><br/>
      <img src="docs/screenshots/tests.png" alt="Automated pytest security regression suite showing passing assertions" width="100%" /><br/>
      <sub>One click streams the real <code>pytest</code> safety robot live (39/39 passing!).</sub>
    </td>
  </tr>
</table>

### 6. Security Assessment Reports (Your Report Card)
Track which bugs are **Open**, **In Progress**, or **Remediated**, and export your progress in **Markdown**, **JSON**, or **Print / PDF**.

<p align="center">
  <img src="docs/screenshots/reports.png" alt="Security Assessment Reports page showing all 8 OWASP Top 10 findings with zero horizontal scroll" width="96%" />
</p>

---

## 🧒 How to Use SecureLab (Easy 5th-Grade Guide)

Follow these **6 easy steps** — no hacking background needed!

| Step | What to Do | What You Will Learn |
| :---: | :--- | :--- |
| **Step 1** | **Open the Dashboard** (`Progress Dashboard` on the left menu). Look at the colorful circle score. | Your starting score, badges, and which missions are waiting for you. |
| **Step 2** | **Pick Mission 1 (`Authentication`)** from the left menu (click **`Need a Hint? 💡`** anytime!). | How websites check secret passwords safely. |
| **Step 3** | **Click the red button `Before (Vulnerable)`** and try the test button. | What goes wrong when a lock is weak (notice the yellow/red warning!). |
| **Step 4** | **Click the green button `After (Remediated)`** and try the **exact same test** again! | How a strong fix stops the trick cold (notice the green badge!). |
| **Step 5** | **Answer the 2-question Knowledge Check** at the bottom of the lab. | Turns your lab badge into a green **Completed** checkmark and unlocks a shiny badge! |
| **Step 6** | **Click `Regression Tests` → `Run Live pytest Stream`**, then open **`Assessment Reports` → `Save Snapshot`**. | Watch **39/39 green checks** stream live and save your own downloadable report card! |

💡 **Extra Fun Buttons on the Left Sidebar:**
- **Toggle Light / Dark Theme** — Switch between cool Night Mode and bright Sunny Day Mode!
- **Reset Sandbox Database** — Made a mess or want to start over from zero? Click this to clean everything back to fresh practice data!

---

## 🎮 The 8 Safety Missions

| # | Mission | Everyday Example | What the Trick Does (Before) | How the Fix Stops It (After) | Standard Tag |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | **Authentication Security** | Secret Clubhouse Password | Tells strangers which names exist & lets them guess forever. | Same polite error for everyone, super-strong scrambled passwords (`scrypt`), and locks the door after **5 wrong tries**. | `CWE-287` · `CWE-307` |
| **2** | **Access-Control Design** | School Locker Keys | Anyone can open Alice's or the Principal's locker just by changing the number! | Checks **your real ID card on the server** — if it's not your locker, you get a `403 Forbidden`. | `CWE-639` · `CWE-862` |
| **3** | **Input Validation & Encoding** | Checking Letters at the Post Office | Accepts silly numbers (`-50`), sneaky links (`javascript:`), or fake code tags. | Checks every box against a strict rulebook and turns `<script>` symbols into harmless plain text. | `CWE-20` · `CWE-79` |
| **4** | **Session Management** | Theme-Park Wristband | Gives easy-to-guess wristbands that never expire, even after you leave. | Gives unguessable 256-bit wristbands, swaps them on login, sets a timer, and cancels them when you log out. | `CWE-384` · `CWE-613` |
| **5** | **SQL Database Queries** | Asking a Librarian for a Book | Glues the visitor's sentence right into the librarian's instructions! | Uses safe fill-in-the-blank questions (`?`), checks sort names on a whitelist, and hides private cost columns. | `CWE-89` |
| **6** | **Security Headers** | Invisible Helmet & Shield | Sends web pages out with zero browser protection rules. | Sends **8 strong shield rules** (`CSP` with nonces, `DENY`, `nosniff`, `no-store`) for **100/100 (A+)**! | `CWE-693` · `CWE-1021` |
| **7** | **CSRF Protection** | Fake Permission Slip | Lets a prank website submit hidden forms pretending to be you! | Checks `Origin`, `Sec-Fetch-Site`, `SameSite=Lax`, and a constant-time secret CSRF token. | `CWE-352` |
| **8** | **Safe File Uploads** | Checking a School Backpack | Accepts `../` paths, `avatar.php.png`, spoofed MIME types, and huge files. | Checks real **magic bytes**, rejects traversal/double extensions, renames to UUIDs, and serves as `attachment`. | `CWE-434` · `CWE-22` |

---

## ✨ What's New in v1.1

All top recommended upgrades are now live:
- ⚡ **Faster `pytest` suite (`~23s → ~8s` for 39 tests):** Session-scoped seeded SQLite template copied per test while keeping real `scrypt` hashing.
- 📡 **Live SSE Test Streaming (`/api/tests/stream`):** Real `pytest` assertions stream row-by-row into `/tests` with a live progress bar.
- 📱 **Zero Horizontal Table Scroll at 1280×712:** Compact stacked columns verified on `/tests` and `/reports` (`905px <= 905px`).
- 🔐 **Strict Nonce-Based CSP & Rate Limiting:** Zero `'unsafe-inline'` anywhere (per-request `nonce-...` + native `<progress>` bars) and a thread-safe sliding-window rate limiter returning `429 Retry-After` + `X-RateLimit-*` headers.
- 🎮 **2 New Interactive Labs:** Lab 7 (**CSRF Protection**) and Lab 8 (**Safe File Upload Handling** — strictly in memory).
- 🏆 **Gamification for Beginners:** 10 earnable achievement badges, collapsible **"Need a Hint? 💡"** boxes inside every lab, and 11 plain-English hover glossary tooltips.
- 🎨 **Offline Line-Level Diffs:** Numbered red (`-`) and green (`+`) highlighting on `/compare` and every lab page with zero CDN dependencies.
- 🤖 **GitHub Actions Security CI:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `pytest`, `ruff`, `bandit`, `pip-audit`, `node --check`, and `docker compose config`.

---

## 🚀 Quick Start

### Option A — Run with Docker (Safest & Easiest!)

```bash
cd securelab
docker compose up --build
```

Then open **`http://127.0.0.1:5000`** in your web browser.

> 🔒 Docker wraps SecureLab inside a strict safety box: non-root user, read-only app files, no extra Linux powers (`cap_drop: [ALL]`), and only reachable from your own computer (`127.0.0.1:5000`).

### Option B — Run Locally with Python

```bash
cd securelab
python3 -m venv .venv
source .venv/bin/activate        # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
python wsgi.py
```

Open **`http://127.0.0.1:5000`** in your browser.

### Option C — Run the Robot Safety Tests in Terminal

```bash
pytest -v
```

---

## 🗺️ How SecureLab Works Inside

```mermaid
flowchart LR
    You["🧑 You (Browser)\nStrict Nonce CSP JS"] -->|"X-CSRF-Token + Rate Limit"| App["🐍 Flask App\nsecurelab/app.py"]
    App --> Shields["🛡️ Security Headers\n100/100 (A+)"]
    App --> Labs["🎮 8 Practice Labs\nBefore vs After"]
    App --> Bot["🤖 Live SSE pytest\n39 Safety Checks"]
    App --> Report["📊 Report Card\nMD / JSON / PDF"]
    Labs --> DB[("🗄️ Local SQLite\ndata/securelab.db")]
    Labs --> Pretend[("🧪 Memory Sandbox\nSQL Auth + Uploads")]
    Bot --> Tests["tests/ (9 Test Files)"]
    Report --> DB
```

<details>
<summary><b>🔧 Click here for Developer & Portfolio Details (OWASP, Project Structure & Self-Hardening)</b></summary>

### Folder Structure
```text
securelab/
├── .github/workflows/ci.yml    # GitHub Actions CI: pytest, ruff, bandit, pip-audit
├── Dockerfile                  # Non-root hardened image with Gunicorn --preload
├── docker-compose.yml          # Loopback-only, read-only root, cap_drop ALL
├── LICENSE                     # MIT License
├── requirements.txt            # Pinned Python dependencies
├── pytest.ini                  # Test runner configuration (tmp cache dir)
├── wsgi.py                     # WSGI entrypoint bound to 127.0.0.1:5000
├── docs/screenshots/           # Real app screenshots + SVG banner
├── securelab/
│   ├── app.py                  # Flask app factory, CSP nonces, rate limiter, SSE & APIs
│   ├── config.py               # Secure default & test configuration profiles
│   ├── db.py                   # SQLite WAL schema, race-safe seed, reset & progress
│   ├── lab_catalog.py          # 8 labs, hints, glossary, badges & offline diff highlighter
│   ├── rate_limit.py           # Thread-safe sliding-window rate limiter
│   ├── security.py             # Nonce CSP builder, headers, CSRF, validators & auditor
│   ├── reports.py              # Posture scoring & Markdown/JSON exporters
│   ├── test_runner.py          # Batch + live SSE pytest runner + JUnit XML parser
│   ├── labs/                   # 8 isolated interactive lab engines
│   ├── templates/              # Zero-inline-style Jinja2 templates & 8 lab partials
│   └── static/                 # Offline CSS (dark/light), SVG favicon & CSP-safe JS
└── tests/                      # 39 automated security regression tests across 9 files
```

### Security Controls Built Into SecureLab Itself
- Per-request cryptographic nonce `Content-Security-Policy` with **zero `'unsafe-inline'`**
- Zero inline JavaScript, zero inline event handlers, zero inline `style="..."` attributes, zero `innerHTML`
- Thread-safe per-IP sliding-window rate limiting (`429 Retry-After` + `X-RateLimit-*` headers)
- Session-bound anti-CSRF tokens checked with constant-time `hmac.compare_digest`
- Gunicorn `--preload` so multiple workers share the ephemeral `SECRET_KEY` and initialize SQLite safely once
- Read-only `sqlite3.set_authorizer` blocking writes/DDL/ATTACH/PRAGMA inside the SQL demo DB
- Strict allowlist scope mapping inside the live SSE & batch `pytest` runners (no `shell=True`)

</details>

---

## 🤝 Contributing

Ideas, kid-friendly explanations, new security labs, and bug fixes are welcome!
1. Fork the repo and create a feature branch.
2. Add or update matching tests inside `tests/`.
3. Run `pytest -v` and confirm all checks pass before opening a Pull Request.

---

## 📜 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for full details.

---

<p align="center">
  Made with ❤️ for learning secure coding safely · <b>Stay curious, build strong defenses!</b>
</p>
