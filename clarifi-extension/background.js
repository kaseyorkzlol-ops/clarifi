// ClariFi background.js - MV3 service worker
// Owns page results, external lookups, optional AI analysis, and popup requests.

importScripts("scoring.js");

const tabResults = new Map();
const linkIntentResults = new Map();
let knownBadDomainsCache = null;

const CONFIG_KEYS = {
  safeBrowsingKey: "clarifiSafeBrowsingKey",
  aiEndpoint: "clarifiAiEndpoint",
  aiEnabled: "clarifiAiEnabled",
  backendUrl: "clarifiBackendUrl",
  userToken: "clarifiUserToken",
  clientId: "clarifiClientId",
};

const SUSPICIOUS_URL_PATTERNS = [
  /claim[-_]?(reward|prize|gift)/i,
  /verify[-_]?(account|identity|info)/i,
  /secure[-_]?login[-_]?\d/i,
  /update[-_]?(billing|payment|card)/i,
  /winner[s]?[-_.]/i,
  /free[-_]?(iphone|gift|reward|prize)/i,
];

const SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".loan", ".work", ".gq", ".ml", ".cf", ".tk"];

const SHORTENER_DOMAINS = [
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rebrand.ly", "cutt.ly",
  "is.gd", "buff.ly", "lnkd.in", "tiny.cc", "shorturl.at", "rb.gy"
];

const TRUSTED_DOMAINS = [
  "google.com", "youtube.com", "github.com", "apple.com", "microsoft.com",
  "amazon.com", "wikipedia.org", "reddit.com", "x.com", "linkedin.com",
  "facebook.com", "instagram.com", "netflix.com", "spotify.com", "chase.com",
  "bankofamerica.com", "wellsfargo.com", "irs.gov", "ssa.gov",
];

const IMPERSONATION_TARGETS = [
  { brand: "Amazon", domains: ["amazon.com"], tokens: ["amazon", "prime", "aws"] },
  { brand: "Apple", domains: ["apple.com", "icloud.com"], tokens: ["apple", "icloud"] },
  { brand: "Microsoft", domains: ["microsoft.com", "live.com", "office.com", "outlook.com"], tokens: ["microsoft", "office", "outlook", "onedrive"] },
  { brand: "Google", domains: ["google.com", "gmail.com"], tokens: ["google", "gmail", "workspace"] },
  { brand: "PayPal", domains: ["paypal.com"], tokens: ["paypal"] },
  { brand: "Chase", domains: ["chase.com"], tokens: ["chase"] },
  { brand: "Bank of America", domains: ["bankofamerica.com"], tokens: ["bankofamerica", "bofa"] },
  { brand: "Wells Fargo", domains: ["wellsfargo.com"], tokens: ["wellsfargo"] },
  { brand: "IRS", domains: ["irs.gov"], tokens: ["irs", "taxrefund"] },
  { brand: "SSA", domains: ["ssa.gov"], tokens: ["ssa", "socialsecurity"] },
  { brand: "USPS", domains: ["usps.com"], tokens: ["usps", "postal", "package"] },
];

function levelFromScore(score, trusted = false) {
  return ClariFiScoring.levelFromScore(score, trusted ? 1 : 2, false);
}

function normalizeHost(url) {
  try {
    const parsed = new URL(url);
    if (!["http:", "https:"].includes(parsed.protocol)) return null;
    return parsed.hostname.replace(/^www\./, "").toLowerCase();
  } catch (_) {
    return null;
  }
}

function getRegistrableishDomain(host) {
  return ClariFiScoring.getRegistrableDomain(host);
}

function isTrusted(url) {
  return ClariFiScoring.isTrusted(url);
}

function levenshtein(a, b) {
  const matrix = Array.from({ length: b.length + 1 }, (_, index) => [index]);
  for (let index = 0; index <= a.length; index += 1) matrix[0][index] = index;
  for (let row = 1; row <= b.length; row += 1) {
    for (let col = 1; col <= a.length; col += 1) {
      matrix[row][col] = b[row - 1] === a[col - 1]
        ? matrix[row - 1][col - 1]
        : Math.min(matrix[row - 1][col - 1] + 1, matrix[row][col - 1] + 1, matrix[row - 1][col] + 1);
    }
  }
  return matrix[b.length][a.length];
}

function detectBrandImpersonation(url, visibleText = "") {
  return ClariFiScoring.detectBrandImpersonation(url, visibleText);
}

function classifyScamPattern(url, signals = [], pageText = "") {
  return ClariFiScoring.scoreSignals(signals, { url, pageText }).scamType;
}

function scoreUrl(url) {
  const signals = ClariFiScoring.analyzeUrl(url);
  return { score: Math.min(signals.reduce((sum, signal) => sum + (signal.weight || 0), 0), 55), signals };
}

async function appendAuditEvent(event) {
  const existing = await getStorage(["clarifiAuditLog"]);
  const auditLog = Array.isArray(existing.clarifiAuditLog) ? existing.clarifiAuditLog : [];
  auditLog.unshift({ ...event, at: Date.now() });
  await setStorage({ clarifiAuditLog: auditLog.slice(0, 50) });
  syncEvent({ eventType: event.kind || "audit", ...event }).catch(() => {});
}

async function getClientId() {
  const existing = await getStorage([CONFIG_KEYS.clientId]);
  if (existing[CONFIG_KEYS.clientId]) return existing[CONFIG_KEYS.clientId];
  const id = crypto.randomUUID ? crypto.randomUUID() : `client-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  await setStorage({ [CONFIG_KEYS.clientId]: id });
  return id;
}

function compactEvidence(resultOrEvent) {
  const signals = [
    ...(resultOrEvent.signals || []),
    ...(resultOrEvent.flags || []),
    ...(resultOrEvent.urlSignals || []),
    ...(resultOrEvent.textSignals || []),
    ...(resultOrEvent.externalSignals || []),
  ];
  return ClariFiScoring.dedupeSignals(signals)
    .filter((signal) => (signal.weight || signal.score || 0) > 0 || signal.level === "High" || signal.level === "Medium")
    .slice(0, 8)
    .map((signal) => ({
      type: signal.type,
      level: signal.level || signal.risk,
      label: signal.label,
      detail: signal.detail || signal.reason,
      source: signal.source,
    }));
}

async function syncEvent(event) {
  const config = await getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken]);
  const backendUrl = String(config[CONFIG_KEYS.backendUrl] || "").replace(/\/$/, "");
  const token = config[CONFIG_KEYS.userToken];
  if (!backendUrl || !token) return { ok: false, skipped: "not_connected" };
  const host = event.host || normalizeHost(event.url || "");
  const clientId = event.clientId || await getClientId();
  const url = event.privacy === "host_only" && host ? `https://${host}/` : String(event.url || "").slice(0, 2048);
  const payload = {
    eventType: event.eventType || event.kind || "scan",
    clientId,
    url,
    host,
    pageType: event.pageType || "",
    level: event.level || "",
    score: Number.isFinite(event.score) ? event.score : null,
    scamType: event.scamType || "",
    combination: event.combination || "",
    verdict: event.verdict || "",
    warningType: event.warningType || event.kind || "",
    interactionMode: event.interactionMode || "",
    evidence: compactEvidence(event),
  };
  const response = await fetch(`${backendUrl}/api/user/events`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(payload),
  });
  if (!response.ok) throw new Error(`Sync failed: ${response.status}`);
  return response.json();
}

function sessionKey(tabId) {
  return `tab:${tabId}`;
}

async function getStoredTabResult(tabId) {
  if (!tabId) return null;
  if (tabResults.has(tabId)) return tabResults.get(tabId);
  const data = await chrome.storage.session.get(sessionKey(tabId));
  const result = data[sessionKey(tabId)] || null;
  if (result) tabResults.set(tabId, result);
  return result;
}

async function setStoredTabResult(tabId, result) {
  tabResults.set(tabId, result);
  await chrome.storage.session.set({ [sessionKey(tabId)]: result });
}

async function removeStoredTabResult(tabId) {
  tabResults.delete(tabId);
  await chrome.storage.session.remove(sessionKey(tabId));
}

async function scoreLinkIntent(url, context = {}) {
  const knownBad = await checkKnownBadDomains(url);
  const personalBlock = await checkPersonalBlocklist(url);
  const scored = ClariFiScoring.scoreLink({
    url,
    visibleText: context.text || "",
    visibleHost: context.visibleHost || "",
    sourceUrl: context.sourceUrl || "",
    localContext: context.localContext || "",
    pageType: context.pageType || "generic_page",
    externalSignals: [knownBad, personalBlock],
  });
  const result = {
    url,
    score: scored.score,
    level: scored.level,
    trusted: scored.trusted,
    scamType: scored.scamType,
    signals: scored.signals,
    combination: scored.combination,
    recommendation: scored.score >= 60
      ? "Block this click unless you can verify the destination independently."
      : scored.score >= 30
        ? "Pause and verify the real destination before opening."
        : "No major pre-click risk found.",
    checkedAt: Date.now(),
  };
  linkIntentResults.set(url, result);
  syncEvent({
    eventType: scored.score >= 25 ? "preclick" : "link_check",
    url,
    privacy: scored.score >= 25 ? "" : "host_only",
    score: scored.score,
    level: result.level,
    scamType: result.scamType,
    warningType: scored.signals?.[0]?.type || "link_check",
    combination: result.combination,
    signals: scored.signals,
  }).catch(() => {});
  if (scored.score >= 30) appendAuditEvent({ kind: "preclick", url, score: scored.score, level: result.level, scamType: result.scamType, warningType: scored.signals?.[0]?.type });
  return result;
}

function getStorage(keys) {
  return new Promise((resolve) => chrome.storage.local.get(keys, resolve));
}

function setStorage(values) {
  return new Promise((resolve) => chrome.storage.local.set(values, resolve));
}

async function loadKnownBadDomains() {
  if (knownBadDomainsCache) return knownBadDomainsCache;
  try {
    const url = chrome.runtime.getURL("data/known_bad_domains.json");
    const response = await fetch(url);
    if (!response.ok) throw new Error(`HTTP ${response.status} loading ${url}`);
    knownBadDomainsCache = await response.json();
  } catch (error) {
    if (chrome.runtime.getManifest().update_url === undefined) {
      console.warn("[ClariFi] Failed to load bundled blocklist", error);
    }
    return { domains: [] };
  }
  return knownBadDomainsCache;
}

async function checkKnownBadDomains(url) {
  try {
    const host = normalizeHost(url);
    if (!host) {
      return {
        source: "Known bad domains",
        level: "Low",
        label: "Unsupported URL",
        detail: "Local blocklist checks only run on http and https pages.",
        score: 0,
      };
    }
    const { domains } = await loadKnownBadDomains();
    const match = domains.find((domain) => host === domain || host.endsWith(`.${domain}`));
    if (!match) {
      return {
        source: "Known bad domains",
        level: "Low",
        label: "No local blocklist match",
        detail: "The bundled URLhaus-style list did not match this domain.",
        score: 0,
      };
    }
    return {
      source: "Known bad domains",
      level: "High",
      label: "Local blocklist match",
      detail: `Domain matched local blocklist entry: ${match}.`,
      score: 45,
    };
  } catch (_) {
    return {
      source: "Known bad domains",
      level: "Low",
      label: "Lookup unavailable",
      detail: "Local blocklist lookup failed gracefully.",
      score: 0,
    };
  }
}

async function checkSafeBrowsing(url) {
  const config = await getStorage([CONFIG_KEYS.safeBrowsingKey]);
  const apiKey = config[CONFIG_KEYS.safeBrowsingKey];
  if (!apiKey) {
    return {
      source: "Google Safe Browsing",
      level: "Low",
      label: "Not configured",
      detail: "Add an API key in Settings to enable live Safe Browsing lookups.",
      score: 0,
    };
  }

  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`;
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client: { clientId: "clarifi-extension", clientVersion: chrome.runtime.getManifest().version },
        threatInfo: {
          threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: [{ url }],
        },
      }),
    });
    const data = await response.json();
    if (data.matches?.length) {
      return {
        source: "Google Safe Browsing",
        level: "High",
        label: "Threat match found",
        detail: `Matched ${data.matches[0].threatType || "a Safe Browsing threat"}.`,
        score: 55,
      };
    }
    return {
      source: "Google Safe Browsing",
      level: "Low",
      label: "No threat match",
      detail: "Google Safe Browsing returned no known threat for this URL.",
      score: 0,
    };
  } catch (_) {
    return {
      source: "Google Safe Browsing",
      level: "Low",
      label: "Lookup failed",
      detail: "Safe Browsing failed without blocking the base scan.",
      score: 0,
    };
  }
}

async function enrichExternalSignals(result) {
  const [knownBad, safeBrowsing, personalBlock] = await Promise.all([
    checkKnownBadDomains(result.url),
    checkSafeBrowsing(result.url),
    checkPersonalBlocklist(result.url),
  ]);
  return [knownBad, safeBrowsing, personalBlock];
}

async function checkPersonalBlocklist(url) {
  const config = await getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken]);
  if (!config[CONFIG_KEYS.backendUrl] || !config[CONFIG_KEYS.userToken]) {
    return {
      source: "Personal blocklist",
      level: "Low",
      label: "Not connected",
      detail: "Connect a Pro account to use personal blocked sites.",
      score: 0,
    };
  }

  try {
    const response = await fetch(`${config[CONFIG_KEYS.backendUrl].replace(/\/$/, "")}/api/user/blocklist`, {
      headers: { Authorization: `Bearer ${config[CONFIG_KEYS.userToken]}` },
    });
    const data = await response.json();
    const host = normalizeHost(url);
    if (!host) throw new Error("Unsupported URL");
    const match = (data.domains || []).find((domain) => host === domain || host.endsWith(`.${domain}`));
    if (!match) {
      return {
        source: "Personal blocklist",
        level: "Low",
        label: "No personal match",
        detail: "This domain is not on the user's personal blocked-site list.",
        score: 0,
      };
    }
    return {
      source: "Personal blocklist",
      level: "High",
      label: "User-blocked site",
      detail: `This domain matches personal blocklist entry: ${match}.`,
      score: 50,
    };
  } catch (_) {
    return {
      source: "Personal blocklist",
      level: "Low",
      label: "Lookup failed",
      detail: "Personal blocklist lookup failed without blocking the base scan.",
      score: 0,
    };
  }
}

function mergeResult(domData, externalSignals = []) {
  const scored = ClariFiScoring.scorePage({
    url: domData.url,
    pageText: domData.pageText || "",
    domSignals: domData.flags || [],
    externalSignals,
    pageType: domData.pageType,
    title: domData.title || "",
  });
  return {
    ...domData,
    score: scored.score,
    level: scored.level,
    trusted: scored.trusted,
    scamType: scored.scamType,
    combination: scored.combination,
    urlSignals: scored.urlSignals,
    textSignals: scored.textSignals,
    externalSignals,
    flags: scored.signals.filter((signal) => !["url"].includes(signal.type) && !externalSignals.includes(signal)),
    scannedAt: Date.now(),
  };
}

function updateBadge(tabId, result) {
  const color = result.level === "High" ? "#d93025" : result.level === "Medium" ? "#e37400" : "#188038";
  const text = result.level === "High" ? "!" : result.level === "Medium" ? "~" : "";
  chrome.action.setBadgeBackgroundColor({ color, tabId });
  chrome.action.setBadgeText({ text, tabId });
}

async function storeScanResult(tabId, domData) {
  const initialResult = mergeResult(domData, []);
  await setStoredTabResult(tabId, { ...initialResult, externalStatus: "checking" });
  updateBadge(tabId, initialResult);

  const externalSignals = await enrichExternalSignals(domData);
  const fullResult = mergeResult(domData, externalSignals);
  fullResult.externalStatus = "complete";
  await setStoredTabResult(tabId, fullResult);
  updateBadge(tabId, fullResult);
  if (fullResult.score >= 25 || fullResult.level === "High" || fullResult.pageType === "permission_trap") {
    syncEvent({ eventType: "scan", warningType: fullResult.flags?.[0]?.type || fullResult.textSignals?.[0]?.type || fullResult.urlSignals?.[0]?.type || "", ...fullResult }).catch((error) => {
      if (chrome.runtime.getManifest().update_url === undefined) console.warn("[ClariFi] Supabase scan sync failed", error);
    });
  } else {
    syncEvent({ eventType: "scan", privacy: "host_only", url: fullResult.url, pageType: fullResult.pageType, level: fullResult.level, score: fullResult.score, interactionMode: fullResult.interactionMode }).catch(() => {});
  }
}

async function runAiAnalysis(tabId) {
  const result = await getStoredTabResult(tabId);
  if (!result) return { ok: false, error: "No scan result yet." };
  if (result.score < 25) return { ok: false, error: "AI explanation is only available after ClariFi finds a Medium or High interaction risk." };

  const config = await getStorage([CONFIG_KEYS.aiEndpoint, CONFIG_KEYS.aiEnabled, CONFIG_KEYS.backendUrl]);
  if (!config[CONFIG_KEYS.aiEnabled]) return { ok: false, error: "AI scan is disabled." };
  const aiEndpoint = config[CONFIG_KEYS.aiEndpoint] || `${String(config[CONFIG_KEYS.backendUrl] || "").replace(/\/$/, "")}/api/analyze`;
  if (!aiEndpoint || aiEndpoint === "/api/analyze") return { ok: false, error: "Add your ClariFi backend URL in Settings." };

  try {
    const response = await fetch(aiEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: result.url,
        score: result.score,
        flags: result.flags,
        pageType: result.pageType,
        combination: result.combination,
        pageText: localizedEvidenceText(result),
      }),
    });
    const ai = await response.json();
    const updated = { ...result, ai, aiStatus: "complete" };
    tabResults.set(tabId, updated);
    return { ok: true, ai };
  } catch (_) {
    const updated = { ...result, aiStatus: "failed" };
    tabResults.set(tabId, updated);
    return { ok: false, error: "AI endpoint failed without blocking the base scan." };
  }
}

function localizedEvidenceText(result) {
  const passive = ClariFiScoring.isPassivePageType(result.pageType);
  const evidence = [
    ...(result.flags || []),
    ...(result.urlSignals || []),
    ...(result.textSignals || []),
    ...(result.externalSignals || []),
  ].map((signal) => `${signal.label || signal.type}: ${signal.detail || signal.reason || ""} ${signal.text || ""}`.trim());
  if (passive) return evidence.join("\n").slice(0, 2500);
  return evidence.length ? evidence.join("\n").slice(0, 3000) : String(result.pageText || "").slice(0, 1200);
}

async function getUserPlan() {
  const config = await getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken]);
  if (!config[CONFIG_KEYS.backendUrl] || !config[CONFIG_KEYS.userToken]) {
    return { plan: "free", authenticated: false };
  }
  try {
    const response = await fetch(`${config[CONFIG_KEYS.backendUrl].replace(/\/$/, "")}/api/user/plan`, {
      headers: { Authorization: `Bearer ${config[CONFIG_KEYS.userToken]}` },
    });
    return await response.json();
  } catch (_) {
    return { plan: "free", authenticated: false, error: "Plan check failed." };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "SCAN_RESULT") {
    const tabId = sender.tab?.id;
    if (!tabId) return false;
    storeScanResult(tabId, msg.data).catch((error) => console.warn("[ClariFi] Failed to store scan result", error));
    return false;
  }

  if (msg.type === "GET_RESULT") {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tabId = tabs[0]?.id;
      sendResponse({ result: tabId ? await getStoredTabResult(tabId) : null });
    });
    return true;
  }

  if (msg.type === "PRECLICK_CHECK") {
    scoreLinkIntent(msg.url, msg.context || {}).then((result) => sendResponse({ result }));
    return true;
  }

  if (msg.type === "LOG_OVERRIDE") {
    appendAuditEvent({ kind: "override", url: msg.url, score: msg.score, level: msg.level, scamType: msg.scamType });
    sendResponse({ ok: true });
    return true;
  }

  if (msg.type === "SUBMIT_FEEDBACK") {
    getStorage(["clarifiFeedback"]).then(async (existing) => {
      const feedback = Array.isArray(existing.clarifiFeedback) ? existing.clarifiFeedback : [];
      feedback.unshift({ url: msg.url, verdict: msg.verdict, score: msg.score, warningType: msg.warningType, scamType: msg.scamType, at: Date.now() });
      await setStorage({ clarifiFeedback: feedback.slice(0, 100) });
      syncEvent({
        eventType: "feedback",
        url: msg.url,
        verdict: msg.verdict,
        score: msg.score,
        level: msg.level,
        pageType: msg.pageType,
        scamType: msg.scamType,
        warningType: msg.warningType,
        combination: msg.combination,
        signals: msg.signals,
      }).catch(() => {});
      sendResponse({ ok: true });
    });
    return true;
  }

  if (msg.type === "GET_AUDIT_LOG") {
    getStorage(["clarifiAuditLog", "clarifiFeedback"]).then((data) => sendResponse({
      auditLog: data.clarifiAuditLog || [],
      feedback: data.clarifiFeedback || [],
    }));
    return true;
  }

  if (msg.type === "GET_CONFIG") {
    getStorage(Object.values(CONFIG_KEYS)).then((config) => sendResponse({ config }));
    return true;
  }

  if (msg.type === "SAVE_CONFIG") {
    setStorage(msg.config || {}).then(() => sendResponse({ ok: true }));
    return true;
  }

  if (msg.type === "RUN_AI_SCAN") {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tabId = tabs[0]?.id;
      sendResponse(tabId ? await runAiAnalysis(tabId) : { ok: false, error: "No active tab." });
    });
    return true;
  }

  if (msg.type === "GET_USER_PLAN") {
    getUserPlan().then((plan) => sendResponse(plan));
    return true;
  }

  if (msg.type === "ADD_BLOCKED_SITE") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken]).then(async (config) => {
      if (!config[CONFIG_KEYS.backendUrl] || !config[CONFIG_KEYS.userToken]) {
        sendResponse({ ok: false, error: "Connect a Pro account first." });
        return;
      }
      try {
        const tab = tabs[0];
        const result = tab?.id ? await getStoredTabResult(tab.id) : null;
        const domain = msg.domain || (result?.url ? normalizeHost(result.url) : tab?.url ? normalizeHost(tab.url) : "");
        if (!domain) throw new Error("Unsupported URL");
        const response = await fetch(`${config[CONFIG_KEYS.backendUrl].replace(/\/$/, "")}/api/user/blocklist`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${config[CONFIG_KEYS.userToken]}`,
          },
          body: JSON.stringify({ domain }),
        });
        sendResponse(await response.json());
      } catch (_) {
        sendResponse({ ok: false, error: "Could not save blocked site." });
      }
    }));
    return true;
  }

  if (msg.type === "RESCAN") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tabId = tabs[0]?.id;
      if (tabId) chrome.tabs.sendMessage(tabId, { type: "RUN_SCAN" });
    });
    return false;
  }

  if (msg.type === "MUTE_TAB" || msg.type === "UNMUTE_TAB") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tabId = tabs[0]?.id;
      if (tabId) chrome.tabs.sendMessage(tabId, { type: msg.type === "MUTE_TAB" ? "MUTE_SITE" : "UNMUTE_SITE" });
    });
    return false;
  }

  return false;
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading") {
    removeStoredTabResult(tabId);
    chrome.action.setBadgeText({ text: "", tabId });
  }
});

chrome.tabs.onRemoved.addListener((tabId) => removeStoredTabResult(tabId));

chrome.runtime.onInstalled.addListener((details) => {
  syncEvent({ eventType: "install", verdict: details.reason, score: 0, level: "Low" }).catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  syncEvent({ eventType: "session", score: 0, level: "Low" }).catch(() => {});
});
