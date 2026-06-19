// ClariFi popup.js

const $ = (id) => document.getElementById(id);
const CONFIG_KEYS = {
  safeBrowsingKey: "clarifiSafeBrowsingKey",
  aiEndpoint: "clarifiAiEndpoint",
  aiEnabled: "clarifiAiEnabled",
  backendUrl: "clarifiBackendUrl",
  userToken: "clarifiUserToken",
};
const PREFERENCE_KEYS = {
  quietMode: "clarifiQuietMode",
  suppressedSites: "clarifiLowRiskSuppressedSites",
};
const SESSION_SNOOZE_PREFIX = "snooze:";

let mutedState = false;
let currentResult = null;
let toastTimer;
let quietModeSetting = true;
let currentSiteSuppressed = false;
let currentSiteSnoozed = false;
let currentSiteHost = "";

function normalizeHostname(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "").toLowerCase();
  } catch (_) {
    return "";
  }
}

function renderProtectionStatus() {
  const status = $("protection-status");
  if (currentSiteSnoozed) {
    status.textContent = "Snoozed on this site - until browser closes";
    status.className = "protection-status";
    return;
  }
  if (currentResult?.level === "High") {
    status.textContent = "Protected - intervention active";
    status.className = "protection-status high";
    return;
  }
  if (currentResult?.level === "Medium") {
    status.textContent = "Protected - caution detected";
    status.className = "protection-status medium";
    return;
  }
  status.textContent = quietModeSetting || currentSiteSuppressed
    ? "Protected - quiet on safe actions"
    : "Protected - monitoring risky actions";
  status.className = "protection-status";
}

function loadInteractionPreferences() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    currentSiteHost = normalizeHostname(tabs[0]?.url || currentResult?.url || "");
    chrome.storage.sync.get([PREFERENCE_KEYS.quietMode, PREFERENCE_KEYS.suppressedSites], (data) => {
      quietModeSetting = data[PREFERENCE_KEYS.quietMode] !== false;
      const sites = Array.isArray(data[PREFERENCE_KEYS.suppressedSites])
        ? data[PREFERENCE_KEYS.suppressedSites]
        : [];
      currentSiteSuppressed = Boolean(currentSiteHost && sites.includes(currentSiteHost));
      $("setting-quiet-mode").checked = quietModeSetting;
      $("setting-site-suppressed").checked = currentSiteSuppressed;
      $("setting-site-suppressed").disabled = !currentSiteHost;
      $("setting-site-host").textContent = currentSiteHost
        ? `${currentSiteHost} - high-risk warnings remain active.`
        : "Open a normal webpage to configure this option.";
      const snoozeKey = snoozeKeyForHost(currentSiteHost);
      if (!snoozeKey || !chrome.storage?.session) {
        currentSiteSnoozed = false;
        renderProtectionStatus();
        renderFooterActions(currentResult);
        return;
      }
      chrome.storage.session.get([snoozeKey], (sessionData) => {
        currentSiteSnoozed = Boolean(sessionData?.[snoozeKey]);
        renderProtectionStatus();
        renderFooterActions(currentResult);
      });
    });
  });
}

function createElement(tag, options = {}) {
  const element = document.createElement(tag);
  if (options.className) element.className = options.className;
  if (options.text !== undefined) element.textContent = String(options.text);
  return element;
}

function showEmpty(containerId, text) {
  $(containerId).replaceChildren(createElement("div", { className: "empty-state", text }));
}

function createChip(level, text = level) {
  return createElement("span", {
    className: `chip ${levelClass(level)}`,
    text,
  });
}

function createResultRow({ rowClass, chipLevel, chipText, title, body, quote, icon }) {
  const row = createElement("div", { className: rowClass });
  row.append(icon !== undefined
    ? createElement("span", { className: "action-icon", text: icon })
    : createChip(chipLevel, chipText));

  const content = createElement("div", { className: "row-content" });
  content.append(createElement("div", { className: "row-title", text: title }));
  content.append(createElement("div", { className: "row-body", text: body }));
  if (quote) {
    content.append(createElement("div", {
      className: "row-body row-quote",
      text: `"${quote}"`,
    }));
  }
  row.append(content);
  return row;
}

function snoozeKeyForHost(host) {
  return host ? `${SESSION_SNOOZE_PREFIX}${host}` : "";
}

function createSectionHeading(title) {
  const row = createElement("div", { className: "section-heading", text: title });
  return row;
}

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
  return "Protected";
}

function riskScoreText(result) {
  if (!result) return "Risk Level --";
  if ((result.score || 0) < 25) return "Risk Level: Minimal";
  return `Risk Score: ${result.score}/100`;
}

function scoreDesc(score, trusted, flagCount, externalStatus, combination) {
  if (score < 25) {
    return "ClariFi did not find suspicious links, forms, downloads, payment prompts, or permission requests on this page.";
  }
  const suffix = externalStatus === "checking" ? " External reputation checks are still running." : "";
  if (score >= 60) return `ClariFi will stop the risky action and explain what to verify.${suffix}`;
  if (score >= 25) return `ClariFi found a reason to pause, but not enough evidence for a hard block.${suffix}`;
  return `No important click, permission, download, form, or payment risk detected.${suffix}`;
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

function strongestEvidenceLabel(result) {
  if (!result || !["Medium", "High"].includes(result.level)) return null;
  const levelRank = { High: 2, Medium: 1, Low: 0 };
  const signals = globalThis.ClariFiScoring?.dedupeSignals([
    ...(result.signals || []),
    ...(result.evidence || []),
    ...(result.flags || []),
    ...(result.urlSignals || []),
    ...(result.textSignals || []),
    ...(result.externalSignals || []),
  ]) || [];

  return signals
    .filter((signal) => signal.label && (signal.level === "High" || signal.level === "Medium" || signal.risk === "High" || signal.risk === "Medium"))
    .sort((a, b) => {
      const levelDifference = (levelRank[b.level || b.risk] || 0) - (levelRank[a.level || a.risk] || 0);
      return levelDifference || Number(b.weight || b.score || 0) - Number(a.weight || a.score || 0);
    })[0] || null;
}

function render(result) {
  currentResult = result;
  if (!result) {
    $("domain-pill").textContent = "No data";
    $("score-num").textContent = "Risk Level --";
    $("risk-title").textContent = "No interaction result";
    $("score-desc").textContent = "Open a webpage to run a scan.";
    $("scam-type").textContent = "No intent signal";
    $("risk-badge").textContent = "No scan";
    $("risk-evidence").hidden = true;
    showEmpty("flag-list", "Navigate to a page to scan it.");
    showEmpty("signal-list", "No signal data yet.");
    showEmpty("action-list", "Complete a scan to see recommendations.");
    renderAi(null);
    renderFooterActions(null);
    renderProtectionStatus();
    return;
  }

  try {
    $("domain-pill").textContent = new URL(result.url).hostname;
  } catch (_) {
    $("domain-pill").textContent = result.url.slice(0, 30);
  }

  const score = result.score;
  const explanation = result.primaryRisk || globalThis.ClariFiScoring?.primaryRiskExplanation(result) || {
    title: score >= 25 ? "Check This Interaction" : "No Risky Interaction Detected",
    what: "",
    action: "",
  };
  const safe = score < 25;
  $("score-num").textContent = riskScoreText(result);
  $("risk-mark").textContent = result.level === "High" ? "!" : result.level === "Medium" ? "?" : "OK";
  $("risk-mark").className = `risk-mark ${levelClass(result.level)}`;
  $("risk-title").textContent = safe ? "No risky interaction detected." : explanation.title;
  const evidence = strongestEvidenceLabel(result);
  const evidenceLabel = $("risk-evidence");
  evidenceLabel.textContent = evidence ? `Evidence: ${evidence.label}` : "";
  evidenceLabel.className = `risk-evidence ${evidence ? levelClass(evidence.level || evidence.risk) : ""}`.trim();
  evidenceLabel.hidden = safe || !evidence;

  const badge = $("risk-badge");
  badge.textContent = riskLabel(result.score, result.trusted);
  badge.className = `risk-badge ${result.trusted && result.score < 25 ? "low" : levelClass(result.level)}`;
  $("score-desc").textContent = safe
    ? scoreDesc(result.score, result.trusted, result.flags?.length || 0, result.externalStatus, result.combination)
    : explanation.what || scoreDesc(result.score, result.trusted, result.flags?.length || 0, result.externalStatus, result.combination);
  const pageType = result.pageType ? result.pageType.replace(/_/g, " ") : "unknown page";
  const mode = result.interactionMode === "preclick_only" ? "Pre-click only" : "Page + interaction";
  const safeReason = result.safeReason || (result.score < 25 ? "No page-level scam detected." : "");
  $("scam-type").textContent = safe
    ? "Passive page - outbound links checked on hover/click."
    : safeReason
    ? `${mode} - ${safeReason}`
    : `${mode} - ${explanation.action || result.scamType || pageType}`;

  renderFlags(result.flags || []);
  renderSignals(result);
  renderActions(result);
  renderAi(result);
  renderFooterActions(result);
  renderProtectionStatus();
  loadAudit();
}

function renderFlags(flags) {
  if (!flags.length) {
    showEmpty("flag-list", "No risky interaction detected on this page.");
    return;
  }
  $("flag-list").replaceChildren(...flags.map((flag) => createResultRow({
    rowClass: "flag-row",
    chipLevel: flag.risk,
    chipText: flag.risk,
    title: formatFlagType(flag.type),
    body: flag.reason,
    quote: flag.text,
  })));
}

function unavailableSafeCheck(signal) {
  const source = String(signal.source || "");
  const label = String(signal.label || "");
  if (source === "Google Safe Browsing" && label === "Not configured") {
    return {
      title: "Live reputation lookup unavailable",
      body: "This check is not enabled in your current version.",
    };
  }
  if (source === "Personal blocklist" && label === "Not connected") {
    return {
      title: "Personal blocklist inactive",
      body: "Sign in to use your custom blocked-site list.",
    };
  }
  return null;
}

function externalSignalLooksNegative(signal) {
  return Number(signal.score || signal.weight || 0) <= 0 && (signal.level || signal.risk) === "Low";
}

function renderSafeSignals(result) {
  const externalSignals = result.externalSignals || [];
  const unavailable = externalSignals.map(unavailableSafeCheck).filter(Boolean);
  const rows = [
    createSectionHeading("Checked"),
    createResultRow({
      rowClass: "signal-row calm",
      icon: "OK",
      title: "Page behavior scan",
      body: "No suspicious forms, popups, permission prompts, or download triggers found.",
    }),
    createResultRow({
      rowClass: "signal-row calm",
      icon: "OK",
      title: "Link/blocklist scan",
      body: externalSignals.some((signal) => signal.source === "Known bad domains" && externalSignalLooksNegative(signal))
        ? "No bundled blocklist match."
        : "No bundled blocklist warning for this page.",
    }),
    createResultRow({
      rowClass: "signal-row calm",
      icon: "OK",
      title: "Sensitive action scan",
      body: "No password, payment, OTP, SSN, wallet, or banking field risk detected.",
    }),
  ];

  if (result.trusted) {
    rows.push(createResultRow({
      rowClass: "signal-row calm",
      icon: "OK",
      title: "Trusted source",
      body: "This site is included in ClariFi's trusted-site rules, so reputation lookup was not needed for the safe-page summary.",
    }));
  }

  rows.push(
    createSectionHeading("Still Monitoring"),
    createResultRow({
      rowClass: "signal-row calm",
      icon: "...",
      title: "Outbound links",
      body: "ClariFi checks risky destinations when you hover or click.",
    }),
    createResultRow({
      rowClass: "signal-row calm",
      icon: "...",
      title: "Page changes",
      body: "New popups, forms, permission prompts, and download triggers are watched in the background.",
    })
  );

  if (unavailable.length) {
    rows.push(createSectionHeading("Unavailable Checks"));
    unavailable.forEach((item) => {
      rows.push(createResultRow({
        rowClass: "signal-row muted",
        icon: "-",
        title: item.title,
        body: item.body,
      }));
    });
  }

  $("signal-list").replaceChildren(...rows);
}

function displaySignal(signal, result) {
  const source = String(signal.source || "");
  const label = String(signal.label || "");
  if (label === "DOM behavioral scan") {
    return {
      ...signal,
      label: "Page behavior scan",
      detail: signal.detail?.startsWith("0 inline")
        ? "No obvious suspicious behavior found."
        : signal.detail,
    };
  }
  if (source === "Google Safe Browsing" && label === "Not configured") {
    return {
      ...signal,
      label: "Live reputation lookup unavailable",
      detail: "This check is not enabled in your current version.",
    };
  }
  if (source === "Personal blocklist" && label === "Not connected") {
    return {
      ...signal,
      label: "Personal blocklist inactive",
      detail: "Sign in to use your custom blocked-site list.",
    };
  }
  if (result?.trusted && label === "No reputation record") return null;
  return signal;
}

function renderSignals(result) {
  if ((result?.score || 0) < 25) {
    renderSafeSignals(result);
    return;
  }

  const flags = result.flags || [];
  const signals = [
    {
      level: flags.some((flag) => flag.risk === "High") ? "High" : flags.length ? "Medium" : "Low",
      label: "Page behavior scan",
      detail: flags.length
        ? `${flags.length} suspicious page signal${flags.length !== 1 ? "s" : ""} found.`
        : "No obvious suspicious behavior found.",
    },
    ...(result.urlSignals || []),
    ...(result.textSignals || []),
    ...(result.externalSignals || []),
  ].map((signal) => displaySignal(signal, result)).filter(Boolean);

  $("signal-list").replaceChildren(...signals.map((signal) => createResultRow({
    rowClass: "signal-row",
    chipLevel: signal.level,
    chipText: signal.level,
    title: signal.label,
    body: `${signal.source ? `${signal.source}: ` : ""}${signal.detail || ""}`,
  })));
}

function renderActions(result) {
  const actions = buildActions(result);
  $("action-list").replaceChildren(...actions.map((action) => createResultRow({
    rowClass: "action-row",
    icon: action.icon,
    title: action.title,
    body: action.body,
  })));
}

function renderAudit(data) {
  const auditLog = data?.auditLog || [];
  const feedback = data?.feedback || [];
  const rows = [
    ...auditLog.map((item) => ({ ...item, type: item.kind === "override" ? "Override" : "Pre-click" })),
    ...feedback.map((item) => ({ ...item, type: `Feedback: ${item.verdict}` })),
  ].sort((a, b) => (b.at || 0) - (a.at || 0)).slice(0, 12);

  if (!rows.length) {
    showEmpty("audit-list", "No high-risk clicks, overrides, or feedback logged yet.");
    return;
  }

  $("audit-list").replaceChildren(...rows.map((item) => {
    const host = (() => {
      try { return new URL(item.url).hostname; } catch (_) { return item.url || "Unknown URL"; }
    })();
    const time = item.at ? new Date(item.at).toLocaleString() : "recently";
    const level = item.level || (item.score >= 60 ? "High" : item.score >= 30 ? "Medium" : "Low");
    return createResultRow({
      rowClass: "signal-row",
      chipLevel: level,
      chipText: item.score ?? "FB",
      title: `${item.type} - ${host}`,
      body: `${item.scamType || item.verdict || "risk event"} - ${time}`,
    });
  }));
}

function renderAi(result) {
  const card = $("ai-card");
  if (!result) {
    showEmpty("ai-card", "Run a page scan before using AI explanation.");
    return;
  }
  if (result.ai?.summary) {
    const patterns = Array.isArray(result.ai.patterns) ? result.ai.patterns : [];
    const children = [createElement("strong", { text: result.ai.summary })];
    patterns.forEach((item) => {
      children.push(createElement("div", { className: "row-body", text: `- ${String(item)}` }));
    });
    if (result.ai.recommendedAction) {
      children.push(createElement("div", {
        className: "row-body ai-recommendation",
        text: result.ai.recommendedAction,
      }));
    }
    card.replaceChildren(...children);
    return;
  }
  if (result.aiStatus === "failed") {
    card.replaceChildren(
      createElement("strong", { text: "AI scan failed" }),
      document.createTextNode("The base scan still works. Check your configured endpoint and try again.")
    );
    return;
  }
  showEmpty("ai-card", "AI scan is optional. Enable it in Settings and run it when you want deeper explanation.");
}

function buildActions(result) {
  if (!result || result.score < 25) {
    if (result?.interactionMode === "preclick_only") {
      return [
        { icon: "OK", title: "No risky interaction detected", body: "This page appears passive. ClariFi did not find suspicious forms, downloads, payment prompts, permission requests, or risky outbound clicks." },
        { icon: "i", title: "Why am I seeing this?", body: "ClariFi will continue monitoring page changes and checking outbound links before you open them." },
      ];
    }
    return [
      { icon: "OK", title: "Continue normally", body: "No suspicious links, forms, downloads, payment prompts, or permission requests were detected." },
      { icon: "i", title: "Why am I seeing this?", body: "ClariFi stays quiet on safe pages and keeps watching for riskier interactions." },
    ];
  }
  const actions = [];
  if (result.flags?.some((flag) => flag.type === "sensitive-form")) {
    actions.push({ icon: "!", title: "Do not enter personal data", body: "This page requests sensitive information that may not fit its claimed purpose." });
  }
  if (result.flags?.some((flag) => flag.type === "link-mismatch")) {
    actions.push({ icon: "->", title: "Verify before the click", body: "Hover links and check the ClariFi pre-click preview before opening anything external." });
  }
  const explanation = result.primaryRisk || globalThis.ClariFiScoring?.primaryRiskExplanation(result);
  if (explanation?.action) actions.unshift({ icon: "!", title: explanation.title, body: explanation.action });
  actions.push({ icon: "www", title: "Navigate directly", body: "If this claims to be from a brand you know, close this tab and go to the official site directly." });
  return actions;
}

function renderFooterActions(result) {
  const safe = !result || (result.score || 0) < 25;
  $("btn-block").hidden = safe;
  $("btn-snooze-site").hidden = safe || !currentSiteHost || currentSiteSnoozed;
  $("btn-report").textContent = safe ? "Report issue" : "Report";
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
    $("setting-safe-key").value = "";
    $("setting-safe-key").placeholder = config.safeBrowsingConfigured ? "Configured - enter to replace" : "Not configured";
    $("setting-user-token").value = "";
    $("setting-user-token").placeholder = config.userTokenConfigured ? "Connected - enter to replace" : "Not connected";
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

$("btn-snooze-site").addEventListener("click", () => {
  const key = snoozeKeyForHost(currentSiteHost);
  if (!key) return;
  chrome.storage.session.set({ [key]: true }, () => {
    currentSiteSnoozed = true;
    showToast(`Snoozed on ${currentSiteHost} for this session`);
    $("btn-snooze-site").hidden = true;
    renderProtectionStatus();
  });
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
  showEmpty("ai-card", "Running AI explanation scan...");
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

$("setting-quiet-mode").addEventListener("change", () => {
  quietModeSetting = $("setting-quiet-mode").checked;
  chrome.storage.sync.set({ [PREFERENCE_KEYS.quietMode]: quietModeSetting }, () => {
    renderProtectionStatus();
    showToast(quietModeSetting ? "Quiet Mode enabled" : "Quiet Mode disabled");
  });
});

$("setting-site-suppressed").addEventListener("change", () => {
  if (!currentSiteHost) return;
  chrome.storage.sync.get([PREFERENCE_KEYS.suppressedSites], (data) => {
    const sites = new Set(Array.isArray(data[PREFERENCE_KEYS.suppressedSites])
      ? data[PREFERENCE_KEYS.suppressedSites]
      : []);
    if ($("setting-site-suppressed").checked) sites.add(currentSiteHost);
    else sites.delete(currentSiteHost);
    currentSiteSuppressed = sites.has(currentSiteHost);
    chrome.storage.sync.set({ [PREFERENCE_KEYS.suppressedSites]: [...sites].sort() }, () => {
      renderProtectionStatus();
      showToast(currentSiteSuppressed
        ? "Low-risk hints hidden on this site"
        : "Low-risk hints restored on this site");
    });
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
loadInteractionPreferences();
loadPlan();
loadAudit();
loadResult();
