// ClariFi popup.js

const $ = (id) => document.getElementById(id);
const CONFIG_KEYS = {
  safeBrowsingKey: "clarifiSafeBrowsingKey",
  aiEndpoint: "clarifiAiEndpoint",
  aiEnabled: "clarifiAiEnabled",
  backendUrl: "clarifiBackendUrl",
  userToken: "clarifiUserToken",
};

let mutedState = false;
let currentResult = null;
let toastTimer;

function levelClass(level) {
  return level?.toLowerCase() === "high" ? "high"
    : level?.toLowerCase() === "medium" ? "medium"
    : "low";
}

function scoreColor(score) {
  if (score >= 60) return "#ef5350";
  if (score >= 25) return "#ffa726";
  return "#66bb6a";
}

function riskLabel(score, trusted) {
  if (trusted && score < 25) return "Trusted domain";
  if (score >= 60) return "High Risk";
  if (score >= 25) return "Medium Risk";
  return "Low Risk";
}

function scoreDesc(score, trusted, flagCount, externalStatus, combination) {
  if (trusted && score < 25) return "This is a well-known trusted domain. Stay alert if the page content seems unusual.";
  const suffix = externalStatus === "checking" ? " External checks are still running." : "";
  const combo = combination && combination !== "no major combination" ? ` Combination: ${combination}.` : "";
  if (score >= 60) return `${flagCount} risky moment${flagCount !== 1 ? "s" : ""} detected.${combo} Verify before clicking or typing.${suffix}`;
  if (score >= 25) return `${flagCount} warning sign${flagCount !== 1 ? "s" : ""} found.${combo} ClariFi will interrupt high-risk actions.${suffix}`;
  return `No major click or sensitive-input risk detected on this page.${suffix}`;
}

function formatFlagType(type) {
  return {
    urgency: "Fake urgency language",
    "account-threat": "Account threat language",
    "payment-pressure": "Payment or delivery pressure",
    "irreversible-payment": "Irreversible payment request",
    "sensitive-data": "Sensitive data request",
    "notification-trap": "Notification permission trap",
    "sensitive-form": "Sensitive data request",
    "deceptive-cta": "Deceptive button copy",
    "link-mismatch": "Link destination mismatch",
    "high-value-flow": "High-value account or payment flow",
  }[type] || type;
}

function render(result) {
  currentResult = result;
  if (!result) {
    $("domain-pill").textContent = "No data";
    $("score-num").textContent = "-";
    $("score-desc").textContent = "Open a webpage to run a scan.";
    $("scam-type").textContent = "No intent signal";
    $("risk-badge").textContent = "No scan";
    $("flag-list").innerHTML = `<div class="empty-state">Navigate to a page to scan it.</div>`;
    $("signal-list").innerHTML = `<div class="empty-state">No signal data yet.</div>`;
    $("action-list").innerHTML = `<div class="empty-state">Complete a scan to see recommendations.</div>`;
    renderAi(null);
    return;
  }

  try {
    $("domain-pill").textContent = new URL(result.url).hostname;
  } catch (_) {
    $("domain-pill").textContent = result.url.slice(0, 30);
  }

  const score = result.score;
  const circumference = 213.6;
  const fill = $("ring-fill");
  fill.style.strokeDashoffset = circumference - (score / 100) * circumference;
  fill.style.stroke = scoreColor(result.score);
  $("score-num").textContent = result.trusted && score < 25 ? "OK" : score;

  const badge = $("risk-badge");
  badge.textContent = riskLabel(result.score, result.trusted);
  badge.className = `risk-badge ${result.trusted && result.score < 25 ? "low" : levelClass(result.level)}`;
  $("score-desc").textContent = scoreDesc(result.score, result.trusted, result.flags?.length || 0, result.externalStatus, result.combination);
  const pageType = result.pageType ? result.pageType.replace(/_/g, " ") : "unknown page";
  const mode = result.interactionMode === "preclick_only" ? "Pre-click only" : "Page + interaction";
  const safeReason = result.safeReason || (result.score < 25 ? "No page-level scam detected." : "");
  $("scam-type").textContent = `${pageType} - ${mode} - ${result.scanStatus || result.externalStatus || "scanned"}${safeReason ? ` - ${safeReason}` : result.scamType ? ` - ${result.scamType}` : ""}`;

  renderFlags(result.flags || []);
  renderSignals(result);
  renderActions(result);
  renderAi(result);
  loadAudit();
}

function renderFlags(flags) {
  if (!flags.length) {
    $("flag-list").innerHTML = `<div class="empty-state">No inline flags on this page.</div>`;
    return;
  }
  $("flag-list").innerHTML = flags.map((flag) => `
    <div class="flag-row">
      <span class="chip ${levelClass(flag.risk)}">${flag.risk}</span>
      <div class="row-content">
        <div class="row-title">${formatFlagType(flag.type)}</div>
        <div class="row-body">${flag.reason}</div>
        ${flag.text ? `<div class="row-body" style="margin-top:3px;font-style:italic;opacity:.7">"${escapeHtml(flag.text)}"</div>` : ""}
      </div>
    </div>
  `).join("");
}

function renderSignals(result) {
  const flags = result.flags || [];
  const signals = [
    {
      level: flags.some((flag) => flag.risk === "High") ? "High" : flags.length ? "Medium" : "Low",
      label: "DOM behavioral scan",
      detail: `${flags.length} inline pattern${flags.length !== 1 ? "s" : ""} found on this page.`,
    },
    ...(result.urlSignals || []),
    ...(result.textSignals || []),
    ...(result.externalSignals || []),
  ];

  $("signal-list").innerHTML = signals.map((signal) => `
    <div class="signal-row">
      <span class="chip ${levelClass(signal.level)}">${signal.level}</span>
      <div class="row-content">
        <div class="row-title">${signal.label}</div>
        <div class="row-body">${signal.source ? `${signal.source}: ` : ""}${signal.detail}</div>
      </div>
    </div>
  `).join("");
}

function renderActions(result) {
  const actions = buildActions(result);
  $("action-list").innerHTML = actions.map((action) => `
    <div class="action-row">
      <span class="action-icon">${action.icon}</span>
      <div class="row-content">
        <div class="row-title">${action.title}</div>
        <div class="row-body">${action.body}</div>
      </div>
    </div>
  `).join("");
}

function renderAudit(data) {
  const auditLog = data?.auditLog || [];
  const feedback = data?.feedback || [];
  const rows = [
    ...auditLog.map((item) => ({ ...item, type: item.kind === "override" ? "Override" : "Pre-click" })),
    ...feedback.map((item) => ({ ...item, type: `Feedback: ${item.verdict}` })),
  ].sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 12);

  if (!rows.length) {
    $("audit-list").innerHTML = `<div class="empty-state">No high-risk clicks, overrides, or feedback logged yet.</div>`;
    return;
  }

  $("audit-list").innerHTML = rows.map((item) => {
    const host = (() => {
      try { return new URL(item.url).hostname; } catch (_) { return item.url || "Unknown URL"; }
    })();
    const time = item.at ? new Date(item.at).toLocaleString() : "recently";
    return `
      <div class="signal-row">
        <span class="chip ${levelClass(item.level || (item.score >= 60 ? "High" : item.score >= 30 ? "Medium" : "Low"))}">${item.score ?? "FB"}</span>
        <div class="row-content">
          <div class="row-title">${escapeHtml(item.type)} - ${escapeHtml(host)}</div>
          <div class="row-body">${escapeHtml(item.scamType || item.verdict || "risk event")} - ${escapeHtml(time)}</div>
        </div>
      </div>
    `;
  }).join("");
}

function renderAi(result) {
  const card = $("ai-card");
  if (!result) {
    card.innerHTML = `<div class="empty-state">Run a page scan before using AI explanation.</div>`;
    return;
  }
  if (result.ai?.summary) {
    const patterns = Array.isArray(result.ai.patterns) ? result.ai.patterns : [];
    card.innerHTML = `
      <strong>${escapeHtml(result.ai.summary)}</strong>
      ${patterns.length ? patterns.map((item) => `<div class="row-body">- ${escapeHtml(String(item))}</div>`).join("") : ""}
      ${result.ai.recommendedAction ? `<div class="row-body" style="margin-top:8px">${escapeHtml(result.ai.recommendedAction)}</div>` : ""}
    `;
    return;
  }
  if (result.aiStatus === "failed") {
    card.innerHTML = `<strong>AI scan failed</strong>The base scan still works. Check your Vercel endpoint and try again.`;
    return;
  }
  card.innerHTML = `<div class="empty-state">AI scan is optional. Enable it in Settings and run it when you want deeper explanation.</div>`;
}

function buildActions(result) {
  if (!result || result.score < 25) {
    if (result?.interactionMode === "preclick_only") {
      return [{ icon: "OK", title: "No page-level scam detected", body: "This passive page is checked link-by-link on hover and click. Text previews and snippets are not treated as scams." }];
    }
    return [{ icon: "OK", title: "Continue normally", body: "No major click or sensitive-input risk found. ClariFi stays quiet until loss is possible." }];
  }
  const actions = [];
  if (result.flags?.some((flag) => flag.type === "sensitive-form")) {
    actions.push({ icon: "!", title: "Do not enter personal data", body: "This page requests sensitive information that may not fit its claimed purpose." });
  }
  if (result.flags?.some((flag) => flag.type === "urgency")) {
    actions.push({ icon: "II", title: "Pause before clicking", body: "Urgency tactics are designed to rush you. Verify the source independently." });
  }
  if (result.flags?.some((flag) => flag.type === "link-mismatch")) {
    actions.push({ icon: "->", title: "Verify before the click", body: "Hover links and check the ClariFi pre-click preview before opening anything external." });
  }
  if (result.scamType && result.scamType !== "no clear scam pattern") {
    actions.push({ icon: "ID", title: `Pattern: ${result.scamType}`, body: "This label helps you understand the likely attacker intent instead of treating every warning the same." });
  }
  actions.push({ icon: "www", title: "Navigate directly", body: "If this claims to be from a brand you know, close this tab and go to the official site directly." });
  return actions;
}

function loadResult(attempt = 0) {
  chrome.runtime.sendMessage({ type: "GET_RESULT" }, (response) => {
    if (chrome.runtime.lastError) {
      if (attempt < 8) setTimeout(() => loadResult(attempt + 1), 250 + attempt * 150);
      return;
    }

    const result = response?.result || null;
    render(result);
    if (!result && attempt === 0) chrome.runtime.sendMessage({ type: "RESCAN" });
    if (result?.scannedAt && Date.now() - result.scannedAt > 30000 && attempt === 0) chrome.runtime.sendMessage({ type: "RESCAN" });
    if (result && result.externalStatus !== "complete" && attempt < 8) {
      setTimeout(() => loadResult(attempt + 1), 450 + attempt * 200);
    } else if (!result && attempt < 5) {
      setTimeout(() => loadResult(attempt + 1), 450 + attempt * 200);
    }
  });
}

function loadConfig() {
  chrome.runtime.sendMessage({ type: "GET_CONFIG" }, (response) => {
    const config = response?.config || {};
    $("setting-ai-enabled").checked = Boolean(config[CONFIG_KEYS.aiEnabled]);
    $("setting-backend-url").value = config[CONFIG_KEYS.backendUrl] || "https://clarifihq.com";
    $("setting-ai-endpoint").value = config[CONFIG_KEYS.aiEndpoint] || "";
    $("setting-safe-key").value = config[CONFIG_KEYS.safeBrowsingKey] || "";
    $("setting-user-token").value = config[CONFIG_KEYS.userToken] || "";
  });
}

function loadPlan() {
  chrome.runtime.sendMessage({ type: "GET_USER_PLAN" }, (response) => {
    const plan = response?.plan === "pro" ? "Pro" : "Free";
    $("plan-status").textContent = response?.authenticated ? `Plan: ${plan}` : "Plan: Free, not signed in";
  });
}

function loadAudit() {
  chrome.runtime.sendMessage({ type: "GET_AUDIT_LOG" }, (response) => renderAudit(response || {}));
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;",
  }[char]));
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((tab) => tab.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((panel) => panel.classList.remove("active"));
    btn.classList.add("active");
    $(`panel-${btn.dataset.panel}`).classList.add("active");
  });
});

$("btn-rescan").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "RESCAN" });
  showToast("Rescanning page...");
  setTimeout(loadResult, 900);
  setTimeout(loadResult, 2200);
});

$("btn-mute").addEventListener("click", () => {
  mutedState = !mutedState;
  $("btn-mute").classList.toggle("active", mutedState);
  $("btn-mute").textContent = mutedState ? "Unmute" : "Mute site";
  chrome.runtime.sendMessage({ type: mutedState ? "MUTE_TAB" : "UNMUTE_TAB" });
  showToast(mutedState ? "Inline warnings muted" : "Warnings restored");
});

$("btn-report").addEventListener("click", () => {
  submitFeedback("needs review");
});

$("btn-feedback-safe").addEventListener("click", () => submitFeedback("safe"));
$("btn-feedback-helpful").addEventListener("click", () => submitFeedback("helpful"));
$("btn-feedback-false").addEventListener("click", () => submitFeedback("false_positive"));
$("btn-feedback-missed").addEventListener("click", () => submitFeedback("missed_scam"));

$("btn-block").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "ADD_BLOCKED_SITE" }, (response) => {
    showToast(response?.ok ? "Site added to personal blocklist" : response?.error || "Could not block site");
  });
});

$("btn-ai-scan").addEventListener("click", () => {
  $("ai-card").innerHTML = `<div class="empty-state">Running AI explanation scan...</div>`;
  chrome.runtime.sendMessage({ type: "RUN_AI_SCAN" }, (response) => {
    if (!response?.ok) showToast(response?.error || "AI scan failed");
    loadResult();
  });
});

$("btn-save-settings").addEventListener("click", () => {
  chrome.runtime.sendMessage({
    type: "SAVE_CONFIG",
    config: {
      [CONFIG_KEYS.aiEnabled]: $("setting-ai-enabled").checked,
      [CONFIG_KEYS.backendUrl]: $("setting-backend-url").value.trim().replace(/\/$/, ""),
      [CONFIG_KEYS.aiEndpoint]: $("setting-ai-endpoint").value.trim(),
      [CONFIG_KEYS.safeBrowsingKey]: $("setting-safe-key").value.trim(),
      [CONFIG_KEYS.userToken]: $("setting-user-token").value.trim(),
    },
  }, () => {
    showToast("Settings saved locally");
    loadPlan();
  });
});

function showToast(msg) {
  const toast = $("toast");
  toast.textContent = msg;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 2000);
}

function submitFeedback(verdict) {
  const url = currentResult?.url || "";
  const signals = [
    ...(currentResult?.flags || []),
    ...(currentResult?.urlSignals || []),
    ...(currentResult?.textSignals || []),
    ...(currentResult?.externalSignals || []),
  ];
  const warningType = signals.find((signal) => signal.level === "High" || signal.risk === "High")?.type || signals[0]?.type || "";
  chrome.runtime.sendMessage({
    type: "SUBMIT_FEEDBACK",
    url,
    verdict,
    score: currentResult?.score ?? 0,
    level: currentResult?.level || "",
    pageType: currentResult?.pageType || "",
    scamType: currentResult?.scamType || "",
    combination: currentResult?.combination || "",
    warningType,
    signals,
  }, (response) => {
    showToast(response?.ok ? "Feedback saved for accuracy metrics" : "Could not save feedback");
    loadAudit();
  });
}

loadConfig();
loadPlan();
loadAudit();
loadResult();
