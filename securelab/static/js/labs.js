/* SecureLab interactive sandbox controllers for all 6 modules (strict textContent safety) */
(() => {
  "use strict";

  const { el, clearAndAppend, apiPost, showToast } = window.SecureLab;
  let currentMode = "before";

  const markBadge = (mode) => {
    const id = mode === "before" ? "badge-before" : "badge-after";
    const node = document.getElementById(id);
    if (!node) return;
    node.className = "badge badge-success";
    node.textContent = mode === "before" ? "✓ Explored Before" : "✓ Verified After";
  };

  const renderBox = (targetId, isGood, heading, lines = [], codeText = null, tableNode = null) => {
    const box = document.getElementById(targetId);
    if (!box) return;
    box.className = `result-box ${isGood ? "ok" : "warn"}`;
    const children = [el("strong", { text: heading })];
    if (lines.length > 0) {
      const ul = el("ul", { class: "result-list" }, lines.map((line) => el("li", { text: line })));
      children.push(ul);
    }
    if (codeText !== null) {
      children.push(el("pre", {}, [el("code", { text: codeText })]));
    }
    if (tableNode) children.push(tableNode);
    clearAndAppend(box, children);
  };

  const parseJsonScript = (id) => {
    const s = document.getElementById(id);
    if (!s) return null;
    try {
      return JSON.parse(s.textContent || "null");
    } catch {
      return null;
    }
  };

  const buildHeaderTable = (findings) => {
    const rows = findings.map((f) => {
      const cls = f.quality === "strong" ? "badge-success" : f.quality === "weak" ? "badge-warning" : "badge-danger";
      return el("tr", {}, [
        el("td", { class: "mono", text: f.header }),
        el("td", {}, [el("span", { class: `badge ${cls}`, text: f.quality })]),
        el("td", { class: "mono", text: `${f.earned}/${f.weight}` }),
      ]);
    });
    return el("div", { class: "table-wrap mt-16" }, [
      el("table", {}, [
        el("thead", {}, [el("tr", {}, [el("th", { text: "Header" }), el("th", { text: "Status" }), el("th", { text: "Points" })])]),
        el("tbody", {}, rows),
      ]),
    ]);
  };

  document.addEventListener("DOMContentLoaded", () => {
    // Shared Before / After mode switch
    const btnBefore = document.getElementById("mode-btn-before");
    const btnAfter = document.getElementById("mode-btn-after");
    const setMode = (mode) => {
      currentMode = mode;
      if (btnBefore && btnAfter) {
        btnBefore.className = `mode-btn ${mode === "before" ? "active-before" : ""}`;
        btnAfter.className = `mode-btn ${mode === "after" ? "active-after" : ""}`;
      }
      showToast(`Sandbox switched to ${mode === "before" ? "Before (Vulnerable)" : "After (Remediated)"} mode.`);
    };
    if (btnBefore) btnBefore.addEventListener("click", () => setMode("before"));
    if (btnAfter) btnAfter.addEventListener("click", () => setMode("after"));

    // ------------------------------------------------------------------
    // Lab 1: Authentication Security
    // ------------------------------------------------------------------
    const authLoginBtn = document.getElementById("auth-login-btn");
    if (authLoginBtn) {
      authLoginBtn.addEventListener("click", async () => {
        const username = document.getElementById("auth-username").value;
        const password = document.getElementById("auth-password").value;
        const { status, data } = await apiPost("/api/labs/auth-security/login", {
          username,
          password,
          mode: currentMode,
        });
        markBadge(currentMode);
        const lines = [
          `HTTP ${status} — ${data.message || data.error}`,
          `Hash algorithm: ${data.hash_algorithm || "n/a"} · Latency: ${data.elapsed_ms ?? "?"}ms`,
          `Account existence leaked: ${data.leaks_account_existence ? "YES (vulnerable)" : "NO (uniform)"}`,
          ...(data.findings || []),
        ];
        renderBox("auth-result", currentMode === "after" && !data.leaks_account_existence, `Mode: ${currentMode.toUpperCase()}`, lines);
      });

      document.getElementById("auth-burst-btn")?.addEventListener("click", async () => {
        const username = document.getElementById("auth-username").value || "alice";
        const log = [];
        for (let i = 1; i <= 6; i++) {
          const { status, data } = await apiPost("/api/labs/auth-security/login", {
            username,
            password: `WrongAttempt#${i}`,
            mode: currentMode,
          });
          log.push(`Attempt #${i}: HTTP ${status} — ${data.message || data.error}`);
        }
        markBadge(currentMode);
        renderBox("auth-result", currentMode === "after", `Burst test (6 attempts) in ${currentMode.toUpperCase()} mode`, log);
      });

      document.getElementById("auth-reset-lockouts-btn")?.addEventListener("click", async () => {
        await apiPost("/api/labs/auth-security/reset-lockouts", {});
        showToast("Lockout counters cleared.");
      });

      document.getElementById("auth-pw-check-btn")?.addEventListener("click", async () => {
        const password = document.getElementById("auth-pw-check-input").value;
        const { data } = await apiPost("/api/labs/auth-security/password-check", { password });
        const lines = Object.entries(data.checks || {}).map(([rule, ok]) => `${ok ? "✓" : "✗"} ${rule.replaceAll("_", " ")}`);
        renderBox("auth-pw-result", data.passed, `Policy Score: ${data.score}% (${data.passed ? "Strong" : "Weak"})`, lines);
      });
    }

    // ------------------------------------------------------------------
    // Lab 2: Access Control (IDOR / RBAC)
    // ------------------------------------------------------------------
    const acFetchBtn = document.getElementById("ac-fetch-doc-btn");
    if (acFetchBtn) {
      acFetchBtn.addEventListener("click", async () => {
        const actor = document.getElementById("ac-actor").value;
        const doc_id = Number(document.getElementById("ac-doc-id").value);
        const { status, data } = await apiPost("/api/labs/access-control/document", {
          actor,
          doc_id,
          mode: currentMode,
        });
        markBadge(currentMode);
        const isGood = !data.idor_exposed;
        const lines = [
          `HTTP ${status} — ${data.decision_reason || data.error}`,
          `IDOR exposed: ${data.idor_exposed ? "YES — Unauthorized document leaked!" : "NO"}`,
        ];
        const preview = data.document ? JSON.stringify(data.document, null, 2) : null;
        renderBox("ac-doc-result", isGood, `Document #${doc_id} (${currentMode.toUpperCase()})`, lines, preview);
      });

      document.getElementById("ac-admin-btn")?.addEventListener("click", async () => {
        const actor = document.getElementById("ac-actor").value;
        const claimed_role = document.getElementById("ac-claimed-role").value;
        const { status, data } = await apiPost("/api/labs/access-control/admin-action", {
          actor,
          claimed_role,
          mode: currentMode,
        });
        markBadge(currentMode);
        const lines = [
          `HTTP ${status} — ${data.message}`,
          `Server role: ${data.server_role} · Client claimed: ${data.client_claimed_role}`,
          `Privilege escalation occurred: ${data.privilege_escalated ? "YES (vulnerable)" : "NO"}`,
        ];
        renderBox("ac-admin-result", !data.privilege_escalated, `Admin Action (${currentMode.toUpperCase()})`, lines);
      });
    }

    // ------------------------------------------------------------------
    // Lab 3: Input Validation & Encoding
    // ------------------------------------------------------------------
    const ivSubmitBtn = document.getElementById("iv-submit-btn");
    if (ivSubmitBtn) {
      const presets = parseJsonScript("iv-presets-data") || [];
      document.querySelectorAll(".iv-preset-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          const item = presets[Number(btn.getAttribute("data-index"))];
          if (!item) return;
          document.getElementById("iv-username").value = item.payload.username;
          document.getElementById("iv-email").value = item.payload.email;
          document.getElementById("iv-website").value = item.payload.website;
          document.getElementById("iv-quantity").value = String(item.payload.quantity);
          document.getElementById("iv-comment").value = item.payload.comment;
        });
      });

      ivSubmitBtn.addEventListener("click", async () => {
        const payload = {
          username: document.getElementById("iv-username").value,
          email: document.getElementById("iv-email").value,
          website: document.getElementById("iv-website").value,
          quantity: document.getElementById("iv-quantity").value,
          comment: document.getElementById("iv-comment").value,
        };
        const { status, data } = await apiPost("/api/labs/input-validation/test", {
          mode: currentMode,
          payload,
        });
        markBadge(currentMode);
        if (currentMode === "before") {
          renderBox(
            "iv-result",
            (data.issues_detected || []).length === 0,
            `HTTP ${status} — Permissive Handler Accepted Input`,
            data.issues_detected || ["No issues detected for this input."],
            `Raw HTML source (inert preview):\n${data.raw_html_source}`
          );
        } else if (data.accepted) {
          renderBox(
            "iv-result",
            true,
            `HTTP ${status} — Allowlist Validated & Output Encoded`,
            [data.note, `HTML markup escaped: ${data.markup_escaped ? "YES" : "No special chars"}`],
            `Encoded HTML source:\n${data.encoded_html_source}`
          );
        } else {
          const errs = Object.entries(data.errors || {}).map(([k, v]) => `${k}: ${v}`);
          renderBox("iv-result", true, `HTTP ${status} — Rejected Safely by Server Allowlist`, errs);
        }
      });
    }

    // ------------------------------------------------------------------
    // Lab 4: Secure Session Management
    // ------------------------------------------------------------------
    const smPreauthBtn = document.getElementById("sm-preauth-btn");
    if (smPreauthBtn) {
      let preauthToken = "";
      let activeToken = "";
      let activeCsrf = "";

      const updateSessionUi = (cookieHeader = null) => {
        document.getElementById("sm-preauth-val").textContent = preauthToken ? `${preauthToken.slice(0, 18)}...` : "(none)";
        document.getElementById("sm-active-val").textContent = activeToken ? `${activeToken.slice(0, 18)}...` : "(none)";
        if (cookieHeader) {
          document.getElementById("sm-cookie-preview").textContent = `Set-Cookie: ${cookieHeader}`;
        }
      };

      smPreauthBtn.addEventListener("click", async () => {
        const { data } = await apiPost("/api/labs/session-management/preauth", { mode: currentMode });
        preauthToken = data.session.raw_token;
        activeToken = preauthToken;
        activeCsrf = data.session.csrf_token;
        updateSessionUi(data.session.cookie_header);
        renderBox("sm-result", currentMode === "after", "Pre-Auth Session Created", [
          `Mode: ${currentMode.toUpperCase()}`,
          `Token hash preview in SQLite: ${data.session.token_hash_preview}`,
        ]);
      });

      document.getElementById("sm-login-btn")?.addEventListener("click", async () => {
        const username = document.getElementById("sm-username").value;
        const { data } = await apiPost("/api/labs/session-management/login", {
          username,
          mode: currentMode,
          existing_token: preauthToken,
        });
        markBadge(currentMode);
        if (data.ok) {
          activeToken = data.session.raw_token;
          activeCsrf = data.session.csrf_token;
          updateSessionUi(data.session.cookie_header);
          renderBox("sm-result", data.rotated, data.message, [
            `Token rotated on login: ${data.rotated ? "YES" : "NO"}`,
            `Session fixation vulnerable: ${data.fixation_vulnerable ? "YES" : "NO"}`,
          ]);
        }
      });

      document.getElementById("sm-replay-old-btn")?.addEventListener("click", async () => {
        if (!preauthToken) return showToast("Create a pre-auth session first (step 1).");
        const { status, data } = await apiPost("/api/labs/session-management/validate", { token: preauthToken });
        renderBox("sm-result", !data.valid, `Replay Old Pre-Auth Token — HTTP ${status}`, [data.reason]);
      });

      document.getElementById("sm-idle-btn")?.addEventListener("click", async () => {
        if (!activeToken) return showToast("Authenticate first (step 2).");
        const { status, data } = await apiPost("/api/labs/session-management/validate", {
          token: activeToken,
          simulate_idle_minutes: 20,
        });
        renderBox("sm-result", !data.valid, `Simulated 20-Minute Idle — HTTP ${status}`, [data.reason]);
      });

      document.getElementById("sm-csrf-btn")?.addEventListener("click", async () => {
        if (!activeToken) return showToast("Authenticate first (step 2).");
        const { status, data } = await apiPost("/api/labs/session-management/validate", {
          token: activeToken,
          require_csrf: true,
          submitted_csrf: "",
        });
        renderBox("sm-result", !data.valid, `State Change Missing CSRF Token — HTTP ${status}`, [data.reason]);
      });

      document.getElementById("sm-logout-btn")?.addEventListener("click", async () => {
        if (!activeToken) return showToast("Authenticate first (step 2).");
        const { data: outData } = await apiPost("/api/labs/session-management/logout", {
          token: activeToken,
          mode: currentMode,
        });
        const { status, data: replayData } = await apiPost("/api/labs/session-management/validate", {
          token: activeToken,
        });
        renderBox("sm-result", !replayData.valid, `Logout + Replay Test — HTTP ${status}`, [
          outData.message,
          `Replay verdict: ${replayData.reason}`,
        ]);
      });
    }

    // ------------------------------------------------------------------
    // Lab 5: Secure Database Queries
    // ------------------------------------------------------------------
    const sqlRunBtn = document.getElementById("sql-run-btn");
    if (sqlRunBtn) {
      const presets = parseJsonScript("sql-presets-data") || [];
      document.querySelectorAll(".sql-preset-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          const item = presets[Number(btn.getAttribute("data-index"))];
          if (!item) return;
          document.getElementById("sql-term").value = item.term;
          document.getElementById("sql-sort").value = item.sort;
          document.getElementById("sql-dir").value = item.direction;
        });
      });

      sqlRunBtn.addEventListener("click", async () => {
        const term = document.getElementById("sql-term").value;
        const sort = document.getElementById("sql-sort").value;
        const direction = document.getElementById("sql-dir").value;
        const { status, data } = await apiPost("/api/labs/sql-queries/search", {
          term,
          sort,
          direction,
          mode: currentMode,
        });
        markBadge(currentMode);

        const lines = [
          `HTTP ${status} · Rows returned: ${data.row_count ?? 0}`,
          `Internal cost column exposed: ${data.exposes_internal_fields ? "YES (SELECT * leak)" : "NO (projected safely)"}`,
          data.sandbox_note || "",
        ].filter(Boolean);
        if (data.error) lines.unshift(data.error);
        if (data.injection_succeeded) lines.unshift("WARNING: Boolean injection bypassed the LIKE filter!");
        if (data.untrusted_sort_fell_back_to_allowlist) lines.unshift("Untrusted ORDER BY input safely fell back to allowlisted column 'name'.");

        const codeSummary = `SQL:\n${data.sql_executed}\n\nBound Parameters:\n${JSON.stringify(data.parameters || [])}`;
        let tableNode = null;
        if (Array.isArray(data.rows) && data.rows.length > 0) {
          const cols = Object.keys(data.rows[0]);
          const thead = el("thead", {}, [el("tr", {}, cols.map((c) => el("th", { text: c })))]);
          const tbody = el("tbody", {}, data.rows.slice(0, 6).map((r) => el("tr", {}, cols.map((c) => el("td", { text: String(r[c]) })))));
          tableNode = el("div", { class: "table-wrap mt-16" }, [el("table", {}, [thead, tbody])]);
        }

        renderBox(
          "sql-result",
          currentMode === "after" && !data.injection_succeeded && !data.exposes_internal_fields,
          `Query Result (${currentMode.toUpperCase()})`,
          lines,
          codeSummary,
          tableNode
        );
      });
    }

    // ------------------------------------------------------------------
    // Lab 6: Security Headers
    // ------------------------------------------------------------------
    const hdrProbeBtn = document.getElementById("hdr-probe-btn");
    if (hdrProbeBtn) {
      const presets = parseJsonScript("hdr-presets-data") || {};
      hdrProbeBtn.addEventListener("click", async () => {
        // Also fetch the real probe endpoint to inspect live network headers
        await fetch(`/api/labs/security-headers/probe?mode=${currentMode}`, { cache: "no-store" });
        const { data } = await apiPost("/api/labs/security-headers/audit", { mode: currentMode });
        markBadge(currentMode);
        const a = data.audit;
        renderBox(
          "hdr-probe-result",
          a.score >= 88,
          `Live Probe Score: ${a.score}/100 (Grade ${a.grade})`,
          [`Server header: ${a.server_header}`, `Version leaked: ${a.server_version_exposed ? "YES" : "NO"}`],
          null,
          buildHeaderTable(a.findings)
        );
      });

      document.getElementById("hdr-weak-csp-btn")?.addEventListener("click", () => {
        if (presets.weak_csp_example) {
          document.getElementById("hdr-custom-csp").value = presets.weak_csp_example;
        }
      });

      document.getElementById("hdr-score-custom-btn")?.addEventListener("click", async () => {
        const enabled_headers = {};
        document.querySelectorAll("#hdr-builder-toggles input[data-header]").forEach((cb) => {
          enabled_headers[cb.getAttribute("data-header")] = cb.checked;
        });
        const custom_csp = document.getElementById("hdr-custom-csp").value;
        const { data } = await apiPost("/api/labs/security-headers/audit", {
          mode: "custom",
          enabled_headers,
          custom_csp,
        });
        const a = data.audit;
        if (a.score >= 88) markBadge("after");
        renderBox(
          "hdr-custom-result",
          a.score >= 88,
          `Custom Policy Score: ${a.score}/100 (Grade ${a.grade})`,
          [`Server header: ${a.server_header}`],
          null,
          buildHeaderTable(a.findings)
        );
      });
    }
  });
})();

/* ----------------------------------------------------------------------
   v1.1 Lab Controllers: Friendly Hint toggle, Lab 7 (CSRF), Lab 8 (Uploads)
   ---------------------------------------------------------------------- */
document.addEventListener("DOMContentLoaded", () => {
  const { el, clearAndAppend, apiPost } = window.SecureLab;

  const getCurrentMode = () => {
    const afterBtn = document.getElementById("mode-btn-after");
    return afterBtn && afterBtn.classList.contains("active-after") ? "after" : "before";
  };

  const markLabBadge = (mode) => {
    const node = document.getElementById(mode === "before" ? "badge-before" : "badge-after");
    if (!node) return;
    node.className = "badge badge-success";
    node.textContent = mode === "before" ? "✓ Explored Before" : "✓ Verified After";
  };

  const renderPanel = (targetId, isGood, heading, lines = [], codeText = null) => {
    const box = document.getElementById(targetId);
    if (!box) return;
    box.className = `result-box ${isGood ? "ok" : "warn"}`;
    const children = [el("strong", { text: heading })];
    if (lines.length > 0) {
      children.push(el("ul", { class: "result-list" }, lines.map((line) => el("li", { text: line }))));
    }
    if (codeText !== null) {
      children.push(el("pre", {}, [el("code", { text: codeText })]));
    }
    clearAndAppend(box, children);
  };

  const readJson = (id) => {
    const node = document.getElementById(id);
    if (!node) return null;
    try {
      return JSON.parse(node.textContent || "null");
    } catch {
      return null;
    }
  };

  // Collapsible beginner-friendly hint toggle
  const hintBtn = document.getElementById("hint-toggle-btn");
  const hintBox = document.getElementById("lab-hint-box");
  if (hintBtn && hintBox) {
    hintBtn.addEventListener("click", () => {
      const nowHidden = hintBox.classList.toggle("hidden");
      hintBtn.textContent = nowHidden ? "Need a Hint? 💡" : "Hide Hint";
    });
  }

  // Lab 7: CSRF Protection
  const csrfBtn = document.getElementById("csrf-submit-btn");
  if (csrfBtn) {
    const presets = readJson("csrf-presets-data") || [];
    document.querySelectorAll(".csrf-preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sc = presets[Number(btn.getAttribute("data-index"))];
        if (!sc) return;
        document.getElementById("csrf-origin").value = sc.origin;
        document.getElementById("csrf-fetch-site").value = sc.sec_fetch_site;
        document.getElementById("csrf-token-state").value =
          sc.include_token === true ? "valid" : sc.include_token === "wrong" ? "wrong" : "missing";
        document.getElementById("csrf-amount").value = String(sc.amount);
        document.getElementById("csrf-recipient").value = sc.recipient;
      });
    });

    csrfBtn.addEventListener("click", async () => {
      const mode = getCurrentMode();
      const tokenState = document.getElementById("csrf-token-state").value;
      const includeToken = tokenState === "valid" ? true : tokenState === "wrong" ? "wrong" : false;
      const { status, data } = await apiPost("/api/labs/csrf-protection/transfer", {
        mode,
        origin: document.getElementById("csrf-origin").value,
        sec_fetch_site: document.getElementById("csrf-fetch-site").value,
        include_token: includeToken,
        samesite_cookie_mode: document.getElementById("csrf-samesite").value,
        recipient: document.getElementById("csrf-recipient").value,
        amount: Number(document.getElementById("csrf-amount").value || 100),
      });
      markLabBadge(mode);
      const lines = [
        `HTTP ${status} — ${data.message || data.error || "Request failed."}`,
        `CSRF exploited: ${data.csrf_exploited ? "YES (forged request accepted!)" : "NO"}`,
        ...(data.reasons || []),
      ];
      renderPanel(
        "csrf-result",
        !data.csrf_exploited && (mode === "after" || !data.executed),
        `CSRF Check (${mode.toUpperCase()})`,
        lines,
        JSON.stringify(data.checks || {}, null, 2)
      );
    });
  }

  // Lab 8: Safe File Upload Handling
  const uplBtn = document.getElementById("upl-submit-btn");
  if (uplBtn) {
    const samples = readJson("upl-presets-data") || [];
    document.querySelectorAll(".upl-preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const s = samples[Number(btn.getAttribute("data-index"))];
        if (!s) return;
        document.getElementById("upl-filename").value = s.filename;
        document.getElementById("upl-mime").value = s.claimed_mime;
        document.getElementById("upl-size").value = String(s.size_bytes);
        document.getElementById("upl-content-kind").value = s.content_kind;
      });
    });

    uplBtn.addEventListener("click", async () => {
      const mode = getCurrentMode();
      const { status, data } = await apiPost("/api/labs/file-uploads/simulate", {
        mode,
        filename: document.getElementById("upl-filename").value,
        claimed_mime: document.getElementById("upl-mime").value,
        size_bytes: Number(document.getElementById("upl-size").value || 0),
        content_kind: document.getElementById("upl-content-kind").value,
      });
      markLabBadge(mode);
      if (mode === "before") {
        const risks = data.risks_detected || [];
        renderPanel(
          "upl-result",
          risks.length === 0,
          `HTTP ${status} — ${data.error || "Permissive Upload Accepted (In-Memory Simulation)"}`,
          data.error ? [data.error] : (risks.length ? risks : ["No obvious risk for this clean file, though checks are still missing."]),
          data.stored_path ? `Simulated path: ${data.stored_path}\nHeaders: ${JSON.stringify(data.download_headers, null, 2)}` : null
        );
      } else if (data.accepted) {
        renderPanel(
          "upl-result",
          true,
          `HTTP ${status} — Upload Verified & Safely Renamed`,
          [data.message, `Stored location: ${data.stored_location}`],
          `Download Headers:\n${JSON.stringify(data.download_headers, null, 2)}`
        );
      } else {
        const rejectLines = (Array.isArray(data.errors) && data.errors.length > 0)
          ? data.errors
          : [data.error || data.message || "Request rejected."];
        renderPanel(
          "upl-result",
          status === 400,
          `HTTP ${status} — ${status === 400 ? "Unsafe Upload Rejected Safely" : "Request Rejected"}`,
          rejectLines
        );
      }
    });
  }
});
