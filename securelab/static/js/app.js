/* SecureLab shared frontend utilities (strict CSP: zero inline handlers, zero inline styles, zero innerHTML) */
(() => {
  "use strict";

  const getCsrfToken = () => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  };

  const showToast = (message) => {
    const toast = document.getElementById("toast");
    if (!toast) return;
    toast.textContent = message;
    toast.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => toast.classList.add("hidden"), 3400);
  };

  const el = (tag, attrs = {}, children = []) => {
    const node = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
    });
    children.forEach((child) => {
      if (typeof child === "string") node.appendChild(document.createTextNode(child));
      else if (child) node.appendChild(child);
    });
    return node;
  };

  const clearAndAppend = (container, nodes) => {
    while (container.firstChild) container.removeChild(container.firstChild);
    nodes.forEach((n) => container.appendChild(n));
  };

  const apiPost = async (url, payload = {}) => {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": getCsrfToken(),
      },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({ ok: false, error: "Invalid JSON response." }));
    return { status: response.status, data, headers: response.headers };
  };

  const buildTestRow = (tc) => {
    const cls = tc.status === "passed" ? "badge-success" : tc.status === "failed" ? "badge-danger" : "badge-neutral";
    return el("tr", {}, [
      el("td", {}, [el("span", { class: `badge ${cls}`, text: tc.status })]),
      el("td", { class: "wrap-cell" }, [
        el("div", { class: "mono" }, [el("strong", { text: tc.name })]),
        el("div", { class: "cell-sub", text: `${tc.duration_ms}ms · ${tc.message}` }),
      ]),
      el("td", { class: "mono card-muted wrap-cell", text: tc.suite }),
      el("td", {}, [el("span", { class: "badge badge-neutral", text: tc.lab_id })]),
    ]);
  };

  const appendHistoryRow = (run) => {
    const hbody = document.getElementById("test-history-body");
    if (!hbody) return;
    const emptyRow = hbody.querySelector("td[colspan]");
    if (emptyRow) emptyRow.parentElement.remove();
    const tr = el("tr", {}, [
      el("td", { class: "mono", text: `#${run.id}` }),
      el("td", {}, [el("span", { class: "badge badge-neutral mono", text: run.scope })]),
      el("td", {}, [el("strong", { text: String(run.passed) }), ` / ${run.total}`]),
      el("td", {}, [el("span", { class: `badge ${run.failed > 0 ? "badge-danger" : "badge-success"}`, text: String(run.failed) })]),
      el("td", { class: "mono", text: `${run.duration_ms}ms` }),
      el("td", { class: "mono card-muted", text: run.created_at }),
    ]);
    hbody.insertBefore(tr, hbody.firstChild);
  };

  const updateTestMetrics = (total, passed, failed, scope, durationText, timeText) => {
    document.getElementById("tm-total").textContent = String(total);
    document.getElementById("tm-passed").textContent = String(passed);
    document.getElementById("tm-failed").textContent = String(failed);
    document.getElementById("tm-scope").textContent = scope;
    if (durationText !== null) document.getElementById("tm-duration").textContent = durationText;
    if (timeText !== null) document.getElementById("tm-time").textContent = timeText;
  };

  window.SecureLab = { el, clearAndAppend, apiPost, showToast };

  // Theme persistence
  const savedTheme = localStorage.getItem("securelab-theme");
  if (savedTheme === "light" || savedTheme === "dark") {
    document.documentElement.setAttribute("data-theme", savedTheme);
  }

  document.addEventListener("DOMContentLoaded", () => {
    const themeBtn = document.getElementById("theme-toggle-btn");
    if (themeBtn) {
      themeBtn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-theme") || "dark";
        const next = current === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        localStorage.setItem("securelab-theme", next);
        showToast(`Switched to ${next} theme.`);
      });
    }

    const menuBtn = document.getElementById("menu-toggle-btn");
    const sidebar = document.getElementById("sidebar");
    if (menuBtn && sidebar) {
      menuBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
    }

    const resetBtn = document.getElementById("reset-lab-btn");
    if (resetBtn) {
      resetBtn.addEventListener("click", async () => {
        if (!window.confirm("Reset the isolated sandbox database to its clean initial state?")) return;
        const { status, data } = await apiPost("/api/reset", {});
        if (status === 200 && data.ok) {
          showToast("Sandbox reset complete. Reloading...");
          setTimeout(() => window.location.reload(), 600);
        } else {
          showToast(data.error || "Reset failed.");
        }
      });
    }

    // Compare page filter
    const compareFilter = document.getElementById("compare-filter");
    if (compareFilter) {
      compareFilter.addEventListener("change", () => {
        const val = compareFilter.value;
        document.querySelectorAll(".compare-card").forEach((card) => {
          const match = val === "all" || card.getAttribute("data-lab-id") === val;
          card.classList.toggle("hidden", !match);
        });
      });
    }

    // Print report button
    const printBtn = document.getElementById("print-report-btn");
    if (printBtn) {
      printBtn.addEventListener("click", () => window.print());
    }

    // Save assessment report snapshot
    const saveReportBtn = document.getElementById("save-report-btn");
    if (saveReportBtn) {
      saveReportBtn.addEventListener("click", async () => {
        saveReportBtn.disabled = true;
        const { status, data } = await apiPost("/api/reports/generate", {});
        saveReportBtn.disabled = false;
        if (status === 200 && data.ok) {
          const r = data.report;
          showToast(`Saved snapshot #${r.id} (${r.overall_score}/100, Grade ${r.grade}).`);
          const tbody = document.getElementById("snapshots-body");
          if (tbody) {
            const emptyRow = tbody.querySelector("td[colspan]");
            if (emptyRow) emptyRow.parentElement.remove();
            const tr = el("tr", {}, [
              el("td", { class: "wrap-cell" }, [el("strong", { text: r.title })]),
              el("td", {}, [el("span", { class: "badge badge-info", text: `${r.overall_score}/100 (${r.grade})` })]),
              el("td", { class: "mono card-muted text-xs", text: r.generated_at }),
              el("td", { class: "no-print" }, [
                el("div", { class: "inline-actions" }, [
                  el("a", { class: "btn btn-sm", href: `/api/reports/${r.id}/export?format=markdown`, text: "MD" }),
                  el("a", { class: "btn btn-sm", href: `/api/reports/${r.id}/export?format=json`, text: "JSON" }),
                ]),
              ]),
            ]);
            tbody.insertBefore(tr, tbody.firstChild);
          }
        } else {
          showToast(data.error || "Could not save report snapshot.");
        }
      });
    }

    // Automated pytest runner with live Server-Sent Events (SSE) streaming
    const runTestsBtn = document.getElementById("run-tests-btn");
    if (runTestsBtn) {
      let activeSource = null;

      const finishUi = (label) => {
        runTestsBtn.disabled = false;
        runTestsBtn.textContent = label || "Run Live pytest Stream";
      };

      const runBatchFallback = async (scope, statusBadge) => {
        const { status, data } = await apiPost("/api/tests/run", { scope });
        finishUi();
        if (status !== 200 || !data.ok) {
          if (statusBadge) statusBadge.textContent = "Run error";
          showToast(data.error || "Test run failed.");
          return;
        }
        const run = data.run;
        updateTestMetrics(run.total, run.passed, run.failed, run.scope, `${run.duration_ms}ms`, run.created_at);
        if (statusBadge) {
          statusBadge.className = `badge ${run.failed === 0 ? "badge-success" : "badge-danger"}`;
          statusBadge.textContent = run.failed === 0 ? "All Passed" : `${run.failed} Failed`;
        }
        const tbody = document.getElementById("test-cases-body");
        if (tbody) clearAndAppend(tbody, run.cases.map(buildTestRow));
        appendHistoryRow(run);
        showToast(`pytest finished: ${run.passed}/${run.total} passed (${run.duration_ms}ms).`);
      };

      runTestsBtn.addEventListener("click", () => {
        if (activeSource) {
          activeSource.close();
          activeSource = null;
        }
        const scope = document.getElementById("test-scope-select")?.value || "all";
        const statusBadge = document.getElementById("test-run-status");
        const tbody = document.getElementById("test-cases-body");
        const progWrap = document.getElementById("stream-progress-wrap");
        const progBar = document.getElementById("stream-progress-bar");
        const progCount = document.getElementById("stream-progress-count");
        const progLabel = document.getElementById("stream-progress-label");

        runTestsBtn.disabled = true;
        runTestsBtn.textContent = "Streaming...";
        if (statusBadge) {
          statusBadge.className = "badge badge-warning";
          statusBadge.textContent = "Streaming live...";
        }
        if (!window.EventSource) {
          runBatchFallback(scope, statusBadge);
          return;
        }

        if (tbody) clearAndAppend(tbody, []);
        if (progWrap) progWrap.classList.remove("hidden");
        if (progBar) progBar.value = 5;
        if (progCount) progCount.textContent = "0 streamed";
        if (progLabel) progLabel.textContent = `Streaming scope '${scope}'...`;
        updateTestMetrics(0, 0, 0, scope, "running...", "Live SSE stream active");

        const es = new EventSource(`/api/tests/stream?scope=${encodeURIComponent(scope)}`);
        activeSource = es;
        let receivedAny = false;

        es.addEventListener("case", (evt) => {
          receivedAny = true;
          const payload = JSON.parse(evt.data);
          const { total, passed, failed } = payload.counts;
          updateTestMetrics(total, passed, failed, scope, `${payload.case.duration_ms}ms`, "Streaming live...");
          if (tbody) tbody.appendChild(buildTestRow(payload.case));
          if (progCount) progCount.textContent = `${passed}/${total} passed`;
          if (progBar) progBar.value = Math.min(95, Math.round((total / 40) * 100));
        });

        es.addEventListener("done", (evt) => {
          es.close();
          activeSource = null;
          const run = JSON.parse(evt.data).run;
          updateTestMetrics(run.total, run.passed, run.failed, run.scope, `${run.duration_ms}ms`, run.created_at);
          if (tbody) clearAndAppend(tbody, run.cases.map(buildTestRow));
          if (statusBadge) {
            statusBadge.className = `badge ${run.failed === 0 ? "badge-success" : "badge-danger"}`;
            statusBadge.textContent = run.failed === 0 ? "All Passed" : `${run.failed} Failed`;
          }
          if (progBar) progBar.value = 100;
          if (progLabel) progLabel.textContent = `Stream complete — ${run.passed}/${run.total} passed in ${run.duration_ms}ms.`;
          if (progCount) progCount.textContent = "100%";
          appendHistoryRow(run);
          finishUi();
          showToast(`pytest finished: ${run.passed}/${run.total} passed (${run.duration_ms}ms).`);
        });

        es.addEventListener("error", () => {
          es.close();
          activeSource = null;
          if (!receivedAny) {
            runBatchFallback(scope, statusBadge);
          } else {
            finishUi();
            if (statusBadge) {
              statusBadge.className = "badge badge-danger";
              statusBadge.textContent = "Stream interrupted";
            }
          }
        });
      });
    }

    // Lab quiz submission
    const quizForm = document.getElementById("lab-quiz-form");
    if (quizForm) {
      quizForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const labId = quizForm.getAttribute("data-lab-id");
        const answers = {};
        new FormData(quizForm).forEach((value, key) => {
          answers[key] = Number(value);
        });
        const { status, data } = await apiPost(`/api/labs/${labId}/quiz`, { answers });
        if (status !== 200 || !data.ok) {
          showToast(data.error || "Quiz submission failed.");
          return;
        }
        const quiz = data.quiz;
        quiz.results.forEach((r) => {
          const fb = document.getElementById(`feedback-${r.id}`);
          if (!fb) return;
          fb.className = `quiz-feedback ${r.correct ? "text-emerald" : "text-rose"}`;
          fb.textContent = `${r.correct ? "Correct:" : "Review:"} ${r.explanation}`;
        });
        const summary = document.getElementById("quiz-summary");
        if (summary) {
          summary.textContent = `Score: ${quiz.correct}/${quiz.total} (${quiz.score}%) ${quiz.passed ? "— Passed!" : "— Retry to pass."}`;
        }
        const badgeQuiz = document.getElementById("badge-quiz");
        if (badgeQuiz && data.progress) {
          badgeQuiz.className = `badge ${data.progress.quiz_passed ? "badge-success" : "badge-warning"}`;
          badgeQuiz.textContent = `${data.progress.quiz_passed ? "✓" : "○"} Quiz Passed (${data.progress.quiz_score}%)`;
        }
        showToast(quiz.passed ? "Knowledge check passed!" : "Review the feedback and try again.");
      });
    }
  });
})();
