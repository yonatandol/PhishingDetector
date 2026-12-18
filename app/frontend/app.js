(() => {
  "use strict";

  const state = {
    activeTab: "upload",
    selectedFile: null,
  };

  // DOM Elements
  const healthPill = document.getElementById("health-pill");
  const healthText = document.getElementById("health-text");

  const statTotal = document.getElementById("stat-total");
  const statPhishing = document.getElementById("stat-phishing");
  const statSafe = document.getElementById("stat-safe");
  const statCache = document.getElementById("stat-cache");

  const tabs = document.querySelectorAll(".tab");
  const tabUpload = document.getElementById("tab-upload");
  const tabPaste = document.getElementById("tab-paste");

  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("file-input");
  const selectedFileName = document.getElementById("selected-file-name");
  const rawEmailInput = document.getElementById("raw-email-input");

  const scanBtn = document.getElementById("scan-btn");
  const clearBtn = document.getElementById("clear-btn");
  const inputError = document.getElementById("input-error");

  const resultBadge = document.getElementById("result-badge");
  const resultEmpty = document.getElementById("result-empty");
  const resultContent = document.getElementById("result-content");
  const verdictHero = document.getElementById("verdict-hero");
  const verdictIcon = document.getElementById("verdict-icon");
  const verdictTitle = document.getElementById("verdict-title");
  const aiBadge = document.getElementById("ai-badge");
  const verdictSummary = document.getElementById("verdict-summary");
  const emailMetaLine = document.getElementById("email-meta-line");
  const reasonsBox = document.getElementById("reasons-box");
  const reasonsList = document.getElementById("reasons-list");
  const techScoreChip = document.getElementById("tech-score-chip");
  const scoreNumber = document.getElementById("score-number");

  const metaInstance = document.getElementById("meta-instance");
  const metaCache = document.getElementById("meta-cache");
  const metaLatency = document.getElementById("meta-latency");
  const metaCount = document.getElementById("meta-count");
  const indicatorsList = document.getElementById("indicators-list");

  const filterPhishing = document.getElementById("filter-phishing");
  const refreshHistoryBtn = document.getElementById("refresh-history-btn");
  const historyTbody = document.getElementById("history-tbody");

  // Helpers
  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showError(msg) {
    inputError.textContent = msg;
    inputError.classList.remove("hidden");
  }

  function clearError() {
    inputError.textContent = "";
    inputError.classList.add("hidden");
  }

  function formatUtcTime(iso) {
    if (!iso) return "—";
    return iso.replace("T", " ").slice(0, 19);
  }

  // Tabs
  function switchTab(tabName) {
    state.activeTab = tabName;
    tabs.forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    tabUpload.classList.toggle("active", tabName === "upload");
    tabPaste.classList.toggle("active", tabName === "paste");
    clearError();
  }

  tabs.forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // File Selection & Drag-and-Drop
  function setSelectedFile(file) {
    state.selectedFile = file || null;
    if (file) {
      selectedFileName.textContent = `${file.name} (${Math.max(1, Math.round(file.size / 1024))} KB)`;
      selectedFileName.classList.remove("hidden");
    } else {
      selectedFileName.textContent = "";
      selectedFileName.classList.add("hidden");
    }
    clearError();
  }

  fileInput.addEventListener("change", (e) => {
    if (e.target.files && e.target.files[0]) {
      setSelectedFile(e.target.files[0]);
    }
  });

  ["dragenter", "dragover"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
    });
  });

  dropzone.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      setSelectedFile(file);
    }
  });

  // Sample Loader Buttons
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const sampleName = btn.dataset.sample;
      clearError();
      try {
        const res = await fetch(`/api/samples/${encodeURIComponent(sampleName)}`);
        if (!res.ok) throw new Error("Failed to load sample email.");
        const data = await res.json();
        switchTab("paste");
        rawEmailInput.value = data.content;
      } catch (err) {
        showError(err.message);
      }
    });
  });

  // Render Scan Result (Verdict-First)
  function renderResult(data) {
    resultEmpty.classList.add("hidden");
    resultContent.classList.remove("hidden");

    const level = data.risk_level || "LOW";
    const score = data.risk_score ?? 0;
    const simple = data.simple_verdict || (data.is_phishing ? "PHISHING" : level === "MEDIUM" ? "SUSPICIOUS" : "SAFE");
    const ai = data.ai_analysis || {};

    resultBadge.textContent = simple;
    resultBadge.className = `risk-pill ${level}`;

    verdictHero.className = `verdict-hero ${simple}`;
    verdictIcon.textContent = simple === "PHISHING" ? "!" : simple === "SUSPICIOUS" ? "?" : "✓";
    verdictTitle.textContent =
      simple === "PHISHING"
        ? "PHISHING — Do Not Trust"
        : simple === "SUSPICIOUS"
        ? "SUSPICIOUS — Verify Sender"
        : "SAFE — Looks Legitimate";

    if (ai.used) {
      aiBadge.textContent = `Gemini AI (${ai.model || "flash"})`;
      aiBadge.classList.remove("hidden");
    } else {
      aiBadge.classList.add("hidden");
    }

    verdictSummary.textContent = data.summary || data.verdict || "";

    const meta = data.metadata || {};
    const sender = meta.sender || data.sender || "";
    const subject = meta.subject || data.subject || "";
    const metaBits = [];
    if (sender) metaBits.push(`<strong>From:</strong> ${escapeHtml(sender)}`);
    if (subject) metaBits.push(`<strong>Subject:</strong> ${escapeHtml(subject)}`);
    if (data.filename) metaBits.push(`<strong>File:</strong> ${escapeHtml(data.filename)}`);
    emailMetaLine.innerHTML = metaBits.join(" &nbsp;&bull;&nbsp; ");

    // Plain-English Reasons (prefer Gemini reasons when available, else top rule titles)
    const indicators = data.indicators || [];
    const plainReasons =
      ai.used && Array.isArray(ai.reasons) && ai.reasons.length > 0
        ? ai.reasons
        : indicators.slice(0, 4).map((ind) => ind.title);

    if (plainReasons.length > 0) {
      reasonsBox.classList.remove("hidden");
      reasonsList.innerHTML = plainReasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("");
    } else {
      reasonsBox.classList.add("hidden");
      reasonsList.innerHTML = "";
    }

    // Technical Details (collapsed cleanly by default)
    techScoreChip.textContent = `Score: ${score}/100 (${level})`;
    scoreNumber.textContent = `${score} / 100 (${level})`;
    metaInstance.textContent = data.served_by || "local";
    metaInstance.title = data.served_by || "local";
    metaCache.textContent = data.cache_hit ? "HIT" : "MISS";
    metaCache.className = `cache-tag ${data.cache_hit ? "hit" : "miss"}`;
    metaLatency.textContent = `${Number(data.latency_ms ?? data.scan_duration_ms ?? 0).toFixed(2)} ms`;
    metaCount.textContent = String(indicators.length);

    if (indicators.length === 0) {
      indicatorsList.innerHTML = `
        <div class="indicator-card low">
          <div class="indicator-title">No technical indicators triggered</div>
          <p class="indicator-detail">Sender, links, wording, and attachments passed all automated checks.</p>
        </div>`;
      return;
    }

    indicatorsList.innerHTML = indicators
      .map(
        (ind) => `
      <div class="indicator-card ${escapeHtml(ind.severity)}">
        <div class="indicator-head">
          <span class="indicator-title">${escapeHtml(ind.title)}</span>
          <span class="indicator-weight">${escapeHtml(ind.severity).toUpperCase()} &bull; +${escapeHtml(ind.weight)} pts</span>
        </div>
        <p class="indicator-detail">${escapeHtml(ind.detail)}</p>
        ${ind.evidence ? `<div class="indicator-evidence">${escapeHtml(ind.evidence)}</div>` : ""}
      </div>`
      )
      .join("");
  }

  // Submit Scan
  async function runScan() {
    clearError();
    scanBtn.disabled = true;
    scanBtn.textContent = "Scanning...";

    try {
      let response;
      if (state.activeTab === "upload") {
        if (!state.selectedFile) {
          throw new Error("Please select or drop a .txt or .eml file first.");
        }
        const formData = new FormData();
        formData.append("file", state.selectedFile);
        response = await fetch("/api/scan/file", { method: "POST", body: formData });
      } else {
        const raw = rawEmailInput.value.trim();
        if (!raw) {
          throw new Error("Please paste email content or load one of the quick demo samples.");
        }
        response = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ raw_text: raw, source: "web_paste" }),
        });
      }

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Scan request failed.");
      }

      renderResult(data);
      await Promise.all([loadHistory(), loadHealth()]);
    } catch (err) {
      showError(err.message);
    } finally {
      scanBtn.disabled = false;
      scanBtn.textContent = "Scan Email";
    }
  }

  scanBtn.addEventListener("click", runScan);

  clearBtn.addEventListener("click", () => {
    setSelectedFile(null);
    fileInput.value = "";
    rawEmailInput.value = "";
    clearError();
  });

  // Load Health
  async function loadHealth() {
    try {
      const res = await fetch("/health");
      const data = await res.json();
      const healthy = res.ok && data.status === "healthy";
      healthPill.className = `health-pill ${healthy ? "healthy" : "unhealthy"}`;
      healthText.textContent = `${healthy ? "Healthy" : "Degraded"} · DB: ${data.database_dialect || data.database} · Cache: ${data.cache} · AI: ${data.ai || "disabled"} · Node: ${data.instance_id}`;
    } catch {
      healthPill.className = "health-pill unhealthy";
      healthText.textContent = "Backend unreachable";
    }
  }

  // Load History
  async function loadHistory() {
    try {
      const onlyPhishing = filterPhishing.checked;
      const res = await fetch(`/api/history?limit=50&only_phishing=${onlyPhishing}`);
      if (!res.ok) return;
      const data = await res.json();

      const stats = data.stats || {};
      statTotal.textContent = String(stats.total_scans ?? 0);
      statPhishing.textContent = String(stats.phishing_detected ?? 0);
      statSafe.textContent = String(stats.safe_or_review ?? 0);
      statCache.textContent = String(stats.cache_hits ?? 0);

      const items = data.items || [];
      if (items.length === 0) {
        historyTbody.innerHTML = `<tr><td colspan="8" class="table-empty">No matching scans recorded yet.</td></tr>`;
        return;
      }

      historyTbody.innerHTML = items
        .map(
          (item) => `
        <tr data-scan-id="${item.id}" title="Click to view full indicator details">
          <td><code>${escapeHtml(formatUtcTime(item.created_at))}</code></td>
          <td>${escapeHtml(item.filename || item.source)}</td>
          <td>${escapeHtml(item.sender || "—")}</td>
          <td>${escapeHtml(item.subject || "(no subject)")}</td>
          <td><strong>${escapeHtml(item.risk_score)}</strong> / 100</td>
          <td><span class="risk-pill ${escapeHtml(item.risk_level)}">${escapeHtml(item.risk_level)}</span></td>
          <td><span class="cache-tag ${item.cache_hit ? "hit" : "miss"}">${item.cache_hit ? "HIT" : "MISS"}</span></td>
          <td><code>${escapeHtml(item.served_by)}</code></td>
        </tr>`
        )
        .join("");

      historyTbody.querySelectorAll("tr[data-scan-id]").forEach((row) => {
        row.addEventListener("click", async () => {
          const id = row.dataset.scanId;
          const detailRes = await fetch(`/api/history/${encodeURIComponent(id)}`);
          if (detailRes.ok) {
            const detail = await detailRes.json();
            renderResult(detail);
            window.scrollTo({ top: 0, behavior: "smooth" });
          }
        });
      });
    } catch {
      // Non-fatal background refresh error
    }
  }

  filterPhishing.addEventListener("change", loadHistory);
  refreshHistoryBtn.addEventListener("click", () => {
    loadHistory();
    loadHealth();
  });

  // Initial load
  loadHealth();
  loadHistory();
})();
