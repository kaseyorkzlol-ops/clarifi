// ClariFi background.js - MV3 service worker
// Owns page results, external lookups, optional AI analysis, and popup requests.

importScripts("vendor/tldts.min.js", "feature-flags.js", "warning-model.js", "scoring.js", "blocklist-policy.js");

const WARNING_RECORD_SCHEMA_VERSION = 1;

const tabResults = new Map();
const tabScanGenerations = new Map();
const tabFrameRiskUntil = new Map();
const frameRiskRelayCache = new Map();
let knownBadDomainsCache = null;
let personalBlocklistCache = null;
const domainReputationCache = new Map();
const PERSONAL_BLOCKLIST_TTL_MS = 5 * 60 * 1000;
const DOMAIN_REPUTATION_TTL_MS = 24 * 60 * 60 * 1000;
const DOMAIN_REPUTATION_NOT_CONFIGURED_TTL_MS = 5 * 60 * 1000;
const FRAME_RISK_DEDUP_MS = 500;
const ACTIVITY_STORAGE_KEY = "clarifiProtectionActivity";
const ANALYTICS_ENABLED_KEY = "clarifiAnalyticsEnabled";
const LAST_PROTECTION_PING_KEY = "clarifiLastProtectionPingDay";
// Set once when onInstalled fires with reason "install", and cleared only after the
// install event is actually accepted by the collector. It stays pending while the
// user has not opted in, so an install is still counted if they consent later
// instead of being lost forever at first run.
const INSTALL_REPORT_PENDING_KEY = "clarifiInstallReportPending";
// Days whose pagesChecked total has already been reported toward the all-time,
// all-users total. Keyed by day string so a retry or a second startup on the same
// day never double-counts (the server also de-duplicates on (client_id, day), but
// checking client-side avoids the network call entirely in the common case).
const REPORTED_PAGE_DAYS_KEY = "clarifiReportedPageDays";
const DEFAULT_TELEMETRY_ENDPOINT = "https://clarifihq.com/api/telemetry/events";
const ACTIVITY_RETENTION_DAYS = 14;
const tabActivityState = new Map();
let protectionActivityWriteQueue = Promise.resolve();

const CONFIG_KEYS = {
  safeBrowsingKey: "clarifiSafeBrowsingKey",
  aiEndpoint: "clarifiAiEndpoint",
  aiEnabled: "clarifiAiEnabled",
  backendUrl: "clarifiBackendUrl",
  userToken: "clarifiUserToken",
  clientId: "clarifiClientId",
  allowDevEndpoints: "clarifiAllowDevEndpoints",
};
const SENSITIVE_MESSAGE_TYPES = new Set([
  "SAVE_CONFIG",
  "GET_CONFIG",
  "GET_RESULT",
  "GET_AUDIT_LOG",
  "GET_ACTIVITY",
  "GET_ANALYTICS_PREFERENCE",
  "SAVE_ANALYTICS_PREFERENCE",
  "TRACK_TELEMETRY",
  "ADD_BLOCKED_SITE",
  "REMOVE_BLOCKED_SITE",
  "RUN_AI_SCAN",
  "GET_USER_PLAN",
  "RESCAN",
  "MUTE_TAB",
  "UNMUTE_TAB",
]);
const CLARIFI_ENDPOINT_HOSTS = new Set(["clarifihq.com", "www.clarifihq.com", "api.clarifihq.com"]);
const LOCAL_DEV_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function normalizeHost(url) {
  try {
    const parsed = new URL(url);
    if (!["http:", "https:"].includes(parsed.protocol)) return null;
    return parsed.hostname.replace(/^www\./, "").toLowerCase();
  } catch (_) {
    return null;
  }
}

async function appendAuditEvent(event) {
  const existing = await getStorage(["clarifiAuditLog"]);
  const auditLog = Array.isArray(existing.clarifiAuditLog) ? existing.clarifiAuditLog : [];
  auditLog.unshift({ ...event, url: sanitizeUrl(event.url || ""), at: Date.now() });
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
  if (!ClariFiFeatures.isEnabled("remoteTelemetry")) return { ok: false, skipped: "disabled_by_feature_policy" };
  const config = await getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken, CONFIG_KEYS.allowDevEndpoints]);
  const backendUrl = normalizeServiceEndpoint(config[CONFIG_KEYS.backendUrl], { allowDev: Boolean(config[CONFIG_KEYS.allowDevEndpoints]) });
  const token = config[CONFIG_KEYS.userToken];
  if (!backendUrl || !token) return { ok: false, skipped: "not_connected" };
  const host = event.host || normalizeHost(event.url || "");
  const clientId = event.clientId || await getClientId();
  const url = event.privacy === "full_url"
    ? sanitizeUrl(event.url || "")
    : host ? `https://${host}/` : "";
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

function sanitizeUrl(url) {
  const sensitiveNames = /^(token|access_token|refresh_token|id_token|code|auth|session|sid|password|pass|key|api_key|apikey|secret|jwt|saml|ticket|email|phone|invite|reset|verification|redirect_uri|credential|oauth|state|nonce|sig)$/i;
  try {
    const parsed = new URL(String(url || ""));
    if (!["http:", "https:"].includes(parsed.protocol)) return "";
    [...parsed.searchParams.keys()].forEach((name) => {
      if (sensitiveNames.test(name)) parsed.searchParams.delete(name);
    });
    parsed.hash = "";
    return parsed.href.slice(0, 1024);
  } catch (_) {
    return "";
  }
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

function getStorage(keys) {
  // Secrets remain background-only. A future credential flow may move short-lived
  // user tokens to chrome.storage.session when browser-restart persistence is unnecessary.
  return new Promise((resolve) => chrome.storage.local.get(keys, resolve));
}

function setStorage(values) {
  return new Promise((resolve) => chrome.storage.local.set(values, resolve));
}

const PRIVACY_SAFE_EVENT_TYPES = new Set([
  "extension_installed",
  "protection_active",
  "popup_opened",
  "manual_rescan",
  "warning_action",
  "warning_feedback",
  "setting_changed",
]);

function cleanTelemetryValue(value, maxLength = 80) {
  return String(value ?? "").trim().slice(0, maxLength);
}

async function sendPrivacySafeTelemetry(eventType, params = {}) {
  if (!ClariFiFeatures.isEnabled("privacySafeAnalytics")) return { ok: false, skipped: "disabled_by_feature_policy" };
  if (!PRIVACY_SAFE_EVENT_TYPES.has(eventType)) return { ok: false, skipped: "event_not_allowed" };
  const config = await getStorage([ANALYTICS_ENABLED_KEY, CONFIG_KEYS.backendUrl, CONFIG_KEYS.allowDevEndpoints]);
  // Opt-out by default: analytics is on unless the user has explicitly turned it
  // off in Settings. An unset value (never opened Settings) counts as enabled.
  // This must stay in lockstep with the disclosure in beta-privacy.html, the
  // onboarding page, and the site privacy policy - all three now describe this as
  // on-by-default with an easy opt-out, not opt-in. If this ever changes back to
  // opt-in, those three must change with it.
  if (config[ANALYTICS_ENABLED_KEY] === false) return { ok: false, skipped: "user_opted_out" };
  const allowDev = Boolean(config[CONFIG_KEYS.allowDevEndpoints]);
  const backendUrl = normalizeServiceEndpoint(config[CONFIG_KEYS.backendUrl], { allowDev });
  const endpoint = backendUrl ? `${backendUrl}/api/telemetry/events` : DEFAULT_TELEMETRY_ENDPOINT;
  const allowedParams = {};
  for (const [key, value] of Object.entries(params)) {
    if (!["action", "level", "risk_bucket", "setting", "value", "source", "pages_checked", "day"].includes(key)) continue;
    allowedParams[key] = cleanTelemetryValue(value);
  }
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      clientId: await getClientId(),
      eventType,
      extensionVersion: chrome.runtime.getManifest().version,
      params: allowedParams,
    }),
  });
  if (!response.ok) throw new Error(`Telemetry failed: ${response.status}`);
  return response.json();
}

// Counts a first-time install exactly once. Installs used to be invisible in
// analytics: the only install event went through syncEvent(), which is gated behind
// the disabled `remoteTelemetry` flag AND requires a signed-in account token, so a
// normal Chrome Web Store install was never recorded anywhere. This routes it
// through the anonymous, consent-gated path instead, which carries only a random
// installation id and the extension version.
//
// If the user has not opted into analytics the flag simply stays pending and is
// retried on the next service-worker start and whenever consent is granted, so
// enabling analytics later still counts the original install rather than losing it.
async function reportPendingInstall() {
  const stored = await getStorage([INSTALL_REPORT_PENDING_KEY]);
  if (stored[INSTALL_REPORT_PENDING_KEY] !== true) return;
  try {
    const response = await sendPrivacySafeTelemetry("extension_installed");
    if (response?.ok) await setStorage({ [INSTALL_REPORT_PENDING_KEY]: false });
  } catch (_) {
    // Offline or collector unavailable - stays pending for a later attempt.
  }
}

function activityDay(timestamp = Date.now()) {
  return new Date(timestamp).toISOString().slice(0, 10);
}

function pruneActivity(days, now = Date.now()) {
  const cutoff = activityDay(now - ((ACTIVITY_RETENTION_DAYS - 1) * 86400000));
  return (Array.isArray(days) ? days : [])
    .filter((entry) => entry && typeof entry.day === "string" && entry.day >= cutoff)
    .map((entry) => ({
      day: entry.day,
      pagesChecked: Math.max(0, Number(entry.pagesChecked) || 0),
      cautionResults: Math.max(0, Number(entry.cautionResults) || 0),
      stopResults: Math.max(0, Number(entry.stopResults) || 0),
    }))
    .sort((a, b) => a.day.localeCompare(b.day));
}

// Reports each fully-closed day's page-check count toward the site-wide "total pages
// analyzed" figure. This deliberately does NOT report today's in-progress count: the
// existing once-a-day "protection_active" ping fires at the FIRST check of the day,
// when the count is often just 1, so reporting live would undercount every day down
// to nearly the number of pings rather than the number of pages actually checked.
// Reporting only after a day closes means the number sent is always the real final
// count for that day. This runs at the same points as reportPendingInstall() (every
// service-worker start), so a closed day is reported the next time Chrome is used
// after midnight, and stays queued (not lost) if that request fails.
async function reportClosedDayPageCounts() {
  if (!ClariFiFeatures.isEnabled("privacySafeAnalytics")) return;
  const stored = await getStorage([ACTIVITY_STORAGE_KEY, REPORTED_PAGE_DAYS_KEY]);
  const days = pruneActivity(stored[ACTIVITY_STORAGE_KEY]);
  const today = activityDay();
  const alreadyReported = new Set(Array.isArray(stored[REPORTED_PAGE_DAYS_KEY]) ? stored[REPORTED_PAGE_DAYS_KEY] : []);
  const unreportedClosedDays = days.filter((entry) => entry.day !== today && entry.pagesChecked > 0 && !alreadyReported.has(entry.day));
  if (!unreportedClosedDays.length) return;

  for (const entry of unreportedClosedDays) {
    try {
      const response = await sendPrivacySafeTelemetry("protection_active", {
        day: entry.day,
        pages_checked: entry.pagesChecked,
      });
      if (response?.ok) alreadyReported.add(entry.day);
    } catch (_) {
      // Offline or collector unavailable - stays unreported for a later attempt.
    }
  }
  // Keep the reported-days ledger bounded to the same retention window as the
  // activity log itself, so it can never grow without limit.
  const retained = [...alreadyReported].filter((day) => days.some((entry) => entry.day === day));
  await setStorage({ [REPORTED_PAGE_DAYS_KEY]: retained });
}

async function recordProtectionActivity(tabId, result) {
  const previous = tabActivityState.get(tabId) || { pageCounted: false, highestRisk: 0 };
  const state = result.warning?.state || ClariFiWarnings.stateFor(result);
  const riskRank = state === "stop" ? 2 : state === "caution" ? 1 : 0;
  const countPage = !previous.pageCounted;
  const countCaution = riskRank >= 1 && previous.highestRisk < 1;
  const countStop = riskRank >= 2 && previous.highestRisk < 2;
  if (!countPage && !countCaution && !countStop) return;

  tabActivityState.set(tabId, { pageCounted: true, highestRisk: Math.max(previous.highestRisk, riskRank) });
  const updateStoredActivity = async () => {
    const stored = await getStorage([ACTIVITY_STORAGE_KEY]);
    const days = pruneActivity(stored[ACTIVITY_STORAGE_KEY]);
    const today = activityDay();
    let entry = days.find((item) => item.day === today);
    if (!entry) {
      entry = { day: today, pagesChecked: 0, cautionResults: 0, stopResults: 0 };
      days.push(entry);
    }
    if (countPage) entry.pagesChecked += 1;
    if (countCaution) entry.cautionResults += 1;
    if (countStop) entry.stopResults += 1;
    await setStorage({ [ACTIVITY_STORAGE_KEY]: days });
    const telemetryState = await getStorage([LAST_PROTECTION_PING_KEY]);
    if (telemetryState[LAST_PROTECTION_PING_KEY] !== today) {
      const riskBucket = riskRank >= 2 ? "stop" : riskRank === 1 ? "caution" : "low";
      sendPrivacySafeTelemetry("protection_active", { risk_bucket: riskBucket })
        .then((response) => response?.ok && setStorage({ [LAST_PROTECTION_PING_KEY]: today }))
        .catch(() => {});
    }
  };
  protectionActivityWriteQueue = protectionActivityWriteQueue.then(updateStoredActivity, updateStoredActivity);
  await protectionActivityWriteQueue;
}

async function getProtectionActivity() {
  const stored = await getStorage([ACTIVITY_STORAGE_KEY]);
  const sevenDayCutoff = activityDay(Date.now() - (6 * 86400000));
  const days = pruneActivity(stored[ACTIVITY_STORAGE_KEY]).filter((entry) => entry.day >= sevenDayCutoff);
  return days.reduce((summary, entry) => {
    summary.pagesChecked += entry.pagesChecked;
    summary.cautionResults += entry.cautionResults;
    summary.stopResults += entry.stopResults;
    return summary;
  }, { pagesChecked: 0, cautionResults: 0, stopResults: 0, days });
}

async function loadKnownBadDomains() {
  if (knownBadDomainsCache) return knownBadDomainsCache;
  try {
    const extensionResourceUrl = chrome.runtime.getURL("data/known_bad_domains.json");
    const response = await fetch(extensionResourceUrl);
    if (!response.ok) throw new Error(`HTTP ${response.status} loading ${extensionResourceUrl}`);
    const data = await response.json();
    knownBadDomainsCache = {
      generatedAt: data.generatedAt || "",
      formatVersion: Number(data.formatVersion || 1),
      compiled: ClariFiBlocklist.compileBlocklist(data),
    };
  } catch (error) {
    if (chrome.runtime.getManifest().update_url === undefined) {
      console.warn("[ClariFi] Failed to load bundled blocklist", error);
    }
    return {
      generatedAt: "",
      formatVersion: 1,
      compiled: ClariFiBlocklist.compileBlocklist({}),
    };
  }
  return knownBadDomainsCache;
}

async function checkKnownBadDomains(url) {
  try {
    const host = normalizeHost(url);
    if (!host) {
      return null;
    }
    const { compiled } = await loadKnownBadDomains();
    const match = ClariFiBlocklist.findMatch(host, compiled);
    if (!match) {
      return null;
    }
    return {
      source: "Known bad domains",
      level: "High",
      label: "Local blocklist match",
      detail: `${match.scope === "exact-host" ? "Host" : "Domain"} matched local blocklist entry: ${match.match}.`,
      score: 45,
    };
  } catch (error) {
    if (chrome.runtime.getManifest().update_url === undefined) {
      console.warn("[ClariFi] Local blocklist lookup unavailable", error);
    }
    return null;
  }
}

function isExtensionPageSender(sender) {
  try {
    const extensionOrigin = chrome.runtime.getURL("");
    return Boolean(sender?.url && sender.url.startsWith(extensionOrigin));
  } catch (_) {
    return false;
  }
}

function isLocalDevEndpoint(parsed) {
  return LOCAL_DEV_HOSTS.has(parsed.hostname) || LOCAL_DEV_HOSTS.has(parsed.host);
}

function isAllowedServiceEndpoint(url, { allowDev = false } = {}) {
  try {
    const parsed = new URL(String(url || ""));
    const host = parsed.hostname.toLowerCase();
    if (parsed.protocol === "https:" && CLARIFI_ENDPOINT_HOSTS.has(host)) return true;
    if (allowDev && parsed.protocol === "http:" && isLocalDevEndpoint(parsed)) return true;
    return false;
  } catch (_) {
    return false;
  }
}

function normalizeServiceEndpoint(url, { allowDev = false } = {}) {
  const value = String(url || "").trim().replace(/\/$/, "");
  if (!value || !isAllowedServiceEndpoint(value, { allowDev })) return "";
  return value;
}

async function checkSafeBrowsing(url) {
  const config = await getStorage([CONFIG_KEYS.safeBrowsingKey]);
  const apiKey = config[CONFIG_KEYS.safeBrowsingKey];
  const safeUrl = sanitizeUrl(url);
  if (!safeUrl) {
    return {
      source: "Google Safe Browsing",
      level: "Low",
      label: "Unsupported URL",
      detail: "Safe Browsing only checks HTTP and HTTPS URLs.",
      score: 0,
    };
  }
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
    const endpoint = `https://safebrowsing.googleapis.com/v5/urls:search?key=${encodeURIComponent(apiKey)}&urls=${encodeURIComponent(safeUrl)}`;
    const response = await fetch(endpoint, {
      method: "GET",
    });
    if (!response.ok) throw new Error(`Safe Browsing HTTP ${response.status}`);
    const data = await response.json();
    if (data.threats?.length) {
      return {
        source: "Google Safe Browsing",
        level: "High",
        label: "Threat match found",
        detail: `Matched ${(data.threats[0].threatTypes || []).join(", ") || "a Safe Browsing threat"}.`,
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
  const [knownBad, safeBrowsing, personalBlock, domainReputation] = await Promise.all([
    checkKnownBadDomains(result.url),
    checkSafeBrowsing(result.url),
    checkPersonalBlocklist(result.url),
    checkDomainReputation(result.url),
  ]);
  return [knownBad, safeBrowsing, personalBlock, domainReputation];
}

async function checkDomainReputation(url) {
  const host = normalizeHost(url);
  if (!host) {
    return {
      type: "domain-reputation",
      source: "ClariFi domain reputation",
      level: "Low",
      label: "Reputation unavailable",
      detail: "Domain reputation only applies to HTTP and HTTPS hostnames.",
      weight: 0,
      score: 0,
      reputation: "unknown",
      confidence: 0,
      independent: false,
    };
  }

  const cached = domainReputationCache.get(host);
  if (cached && cached.expiresAt > Date.now()) return cached.signal;

  const config = await getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken, CONFIG_KEYS.allowDevEndpoints]);
  if (!config[CONFIG_KEYS.userToken]) {
    const signal = {
      type: "domain-reputation",
      source: "ClariFi domain reputation",
      level: "Low",
      label: "Reputation not configured",
      detail: "Connect an account token in Settings to enable live domain reputation.",
      weight: 0,
      score: 0,
      reputation: "not_configured",
      confidence: 0,
      independent: false,
    };
    domainReputationCache.set(host, { signal, expiresAt: Date.now() + DOMAIN_REPUTATION_NOT_CONFIGURED_TTL_MS });
    return signal;
  }
  const backendUrl = normalizeServiceEndpoint(config[CONFIG_KEYS.backendUrl] || "https://clarifihq.com", { allowDev: Boolean(config[CONFIG_KEYS.allowDevEndpoints]) });
  if (!backendUrl) {
    return {
      type: "domain-reputation",
      source: "ClariFi domain reputation",
      level: "Low",
      label: "Reputation endpoint unavailable",
      detail: "The configured reputation endpoint is not an allowed ClariFi HTTPS endpoint.",
      weight: 0,
      score: 0,
      reputation: "not_configured",
      confidence: 0,
      independent: false,
    };
  }
  try {
    const response = await fetch(`${backendUrl}/api/reputation?host=${encodeURIComponent(host)}`);
    if (!response.ok) throw new Error(`Domain reputation HTTP ${response.status}`);
    const data = await response.json();
    const reputation = ["trusted", "neutral", "suspicious", "malicious"].includes(data.reputation)
      ? data.reputation
      : "unknown";
    const confidence = Math.max(0, Math.min(1, Number(data.confidence || 0)));
    const signal = reputation === "malicious"
      ? {
          type: "domain-reputation",
          source: "ClariFi domain reputation",
          level: "High",
          label: "Malicious domain reputation",
          detail: `The reputation service marks ${data.domain || host} as malicious.`,
          weight: 50,
          score: 50,
          reputation,
          confidence,
          category: "reputation",
        }
      : reputation === "suspicious"
        ? {
            type: "domain-reputation",
            source: "ClariFi domain reputation",
            level: "Medium",
            label: "Suspicious domain reputation",
            detail: `The reputation service has cautionary evidence for ${data.domain || host}.`,
            weight: 18,
            score: 18,
            reputation,
            confidence,
            category: "reputation",
          }
        : reputation === "trusted"
          ? {
              type: "domain-reputation",
              source: "ClariFi domain reputation",
              level: "Low",
              label: "Established domain reputation",
              detail: `${data.domain || host} has an established reputation from ${data.source || "the ClariFi reputation database"}.`,
              weight: -30,
              score: -30,
              reputation,
              confidence,
              category: "reputation",
              independent: false,
            }
          : {
              type: "domain-reputation",
              source: "ClariFi domain reputation",
              level: "Low",
              label: "No reputation record",
              detail: "No authoritative reputation record is currently available for this domain.",
              weight: 0,
              score: 0,
              reputation: "unknown",
              confidence: 0,
              independent: false,
            };
    domainReputationCache.set(host, { signal, expiresAt: Date.now() + DOMAIN_REPUTATION_TTL_MS });
    return signal;
  } catch (_) {
    return {
      type: "domain-reputation",
      source: "ClariFi domain reputation",
      level: "Low",
      label: "Reputation lookup unavailable",
      detail: "The reputation service was unavailable, so ClariFi kept using local behavior and threat checks.",
      weight: 0,
      score: 0,
      reputation: "unknown",
      confidence: 0,
      independent: false,
    };
  }
}

async function checkPersonalBlocklist(url) {
  const config = await getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken, CONFIG_KEYS.allowDevEndpoints]);
  const backendUrl = normalizeServiceEndpoint(config[CONFIG_KEYS.backendUrl], { allowDev: Boolean(config[CONFIG_KEYS.allowDevEndpoints]) });
  if (!backendUrl || !config[CONFIG_KEYS.userToken]) {
    return {
      source: "Personal blocklist",
      level: "Low",
      label: "Not connected",
      detail: "Connect a Pro account to use personal blocked sites.",
      score: 0,
    };
  }

  const cacheValid = Boolean(personalBlocklistCache && personalBlocklistCache.expiresAt > Date.now());
  let data = cacheValid ? personalBlocklistCache.data : null;
  try {
    if (!data) {
      const response = await fetch(`${backendUrl}/api/user/blocklist`, {
        headers: { Authorization: `Bearer ${config[CONFIG_KEYS.userToken]}` },
      });
      if (!response.ok) throw new Error(`Personal blocklist HTTP ${response.status}`);
      data = await response.json();
      personalBlocklistCache = { data, expiresAt: Date.now() + PERSONAL_BLOCKLIST_TTL_MS };
    }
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
  const scored = ClariFiScoring.scoreInteractionRisk({
    type: "page_scan",
    url: domData.url,
    localText: domData.pageText || "",
    domSignals: domData.flags || [],
    externalSignals,
    pageType: domData.pageType,
    title: domData.title || "",
  });
  const result = {
    ...domData,
    score: scored.score,
    level: scored.level,
    trusted: scored.trusted,
    scamType: scored.scamType,
    combination: scored.combination,
    primaryRisk: scored.primaryRisk,
    interactionRisk: scored.interactionRisk,
    urlSignals: scored.urlSignals,
    textSignals: scored.textSignals,
    externalSignals,
    flags: scored.signals.filter((signal) =>
      !["url"].includes(signal.type) &&
      !externalSignals.includes(signal) &&
      signal.level !== "Low" &&
      ClariFiScoring.isCoreRiskSignal(signal)
    ),
    scannedAt: Date.now(),
  };
  result.warning = ClariFiFeatures.isEnabled("calmIntervention")
    ? ClariFiWarnings.normalize(result)
    : null;
  return result;
}

function updateBadge(tabId, result) {
  const state = result.warning?.state || ClariFiWarnings.stateFor(result);
  const color = state === "stop" ? "#b63c45" : state === "caution" ? "#b66a16" : "#287a57";
  const text = state === "stop" ? "!" : state === "caution" ? "~" : "";
  chrome.action.setBadgeBackgroundColor({ color, tabId });
  chrome.action.setBadgeText({ text, tabId });
}

async function migrateWarningStorage() {
  const data = await getStorage(["clarifiWarningRecordSchema", "clarifiWarningHistory"]);
  if (data.clarifiWarningRecordSchema === WARNING_RECORD_SCHEMA_VERSION) return;
  const history = Array.isArray(data.clarifiWarningHistory)
    ? data.clarifiWarningHistory
        .map((record) => {
          try {
            const warning = record?.warning?.version === 1 ? record.warning : ClariFiWarnings.normalize(record || {});
            return { version: WARNING_RECORD_SCHEMA_VERSION, warning, at: Number(record?.at || Date.now()) };
          } catch (_) {
            return null;
          }
        })
        .filter(Boolean)
        .slice(0, 100)
    : [];
  await setStorage({ clarifiWarningRecordSchema: WARNING_RECORD_SCHEMA_VERSION, clarifiWarningHistory: history });
}

async function storeScanResult(tabId, domData) {
  const generation = Number(domData.scanId || domData.timestamp || Date.now());
  const previousGeneration = tabScanGenerations.get(tabId) || 0;
  if (generation < previousGeneration) return;
  tabScanGenerations.set(tabId, generation);
  const initialResult = mergeResult(domData, []);
  await setStoredTabResult(tabId, { ...initialResult, externalStatus: "checking" });
  updateBadge(tabId, initialResult);

  const externalSignals = await enrichExternalSignals(domData);
  if (tabScanGenerations.get(tabId) !== generation) return;
  const fullResult = mergeResult(domData, externalSignals);
  fullResult.externalStatus = "complete";
  await setStoredTabResult(tabId, fullResult);
  updateBadge(tabId, fullResult);
  recordProtectionActivity(tabId, fullResult).catch(() => {});
  if (fullResult.score >= 25 || fullResult.level === "High" || fullResult.pageType === "permission_trap") {
    syncEvent({ eventType: "scan", warningType: fullResult.flags?.[0]?.type || fullResult.textSignals?.[0]?.type || fullResult.urlSignals?.[0]?.type || "", ...fullResult }).catch((error) => {
      if (chrome.runtime.getManifest().update_url === undefined) console.warn("[ClariFi] Supabase scan sync failed", error);
    });
  } else {
    syncEvent({ eventType: "scan", privacy: "host_only", url: fullResult.url, pageType: fullResult.pageType, level: fullResult.level, score: fullResult.score, interactionMode: fullResult.interactionMode }).catch(() => {});
  }
}

async function runAiAnalysis(tabId) {
  if (!ClariFiFeatures.isEnabled("connectedAi")) return { ok: false, error: "Connected AI is disabled in this release." };
  const result = await getStoredTabResult(tabId);
  if (!result) return { ok: false, error: "No scan result yet." };
  if (result.score < 25) return { ok: false, error: "AI explanation is only available after ClariFi finds a Medium or High interaction risk." };

  const config = await getStorage([CONFIG_KEYS.aiEndpoint, CONFIG_KEYS.aiEnabled, CONFIG_KEYS.backendUrl, CONFIG_KEYS.allowDevEndpoints]);
  if (!config[CONFIG_KEYS.aiEnabled]) return { ok: false, error: "AI scan is disabled." };
  const allowDev = Boolean(config[CONFIG_KEYS.allowDevEndpoints]);
  const baseBackendUrl = normalizeServiceEndpoint(config[CONFIG_KEYS.backendUrl], { allowDev });
  const aiEndpoint = normalizeServiceEndpoint(config[CONFIG_KEYS.aiEndpoint] || (baseBackendUrl ? `${baseBackendUrl}/api/analyze` : ""), { allowDev });
  if (!aiEndpoint || aiEndpoint === "/api/analyze") return { ok: false, error: "Add your ClariFi backend URL in Settings." };

  try {
    const passive = ClariFiScoring.isPassivePageType(result.pageType) || result.pageType === "email_message";
    const safeAiUrl = passive && normalizeHost(result.url)
      ? `https://${normalizeHost(result.url)}/`
      : sanitizeUrl(result.url);
    const response = await fetch(aiEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: safeAiUrl,
        score: result.score,
        flags: aiEvidence(result),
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
  const passive = ClariFiScoring.isPassivePageType(result.pageType) || result.pageType === "email_message";
  if (passive) return "";
  const evidence = [
    ...(result.flags || []),
    ...(result.urlSignals || []),
    ...(result.textSignals || []),
    ...(result.externalSignals || []),
  ].map((signal) => `${signal.label || signal.type}: ${signal.detail || signal.reason || ""} ${signal.text || ""}`.trim());
  return evidence.length ? evidence.join("\n").slice(0, 3000) : String(result.pageText || "").slice(0, 1200);
}

function aiEvidence(result) {
  return compactEvidence(result).map(({ type, level, label, detail, source }) => ({
    type,
    level,
    label,
    detail,
    source,
  }));
}

async function getUserPlan() {
  const config = await getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken, CONFIG_KEYS.allowDevEndpoints]);
  const backendUrl = normalizeServiceEndpoint(config[CONFIG_KEYS.backendUrl], { allowDev: Boolean(config[CONFIG_KEYS.allowDevEndpoints]) });
  if (!backendUrl || !config[CONFIG_KEYS.userToken]) {
    return { plan: "free", authenticated: false };
  }
  try {
    const response = await fetch(`${backendUrl}/api/user/plan`, {
      headers: { Authorization: `Bearer ${config[CONFIG_KEYS.userToken]}` },
    });
    return await response.json();
  } catch (_) {
    return { plan: "free", authenticated: false, error: "Plan check failed." };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  msg = msg && typeof msg === "object" ? msg : {};
  if (SENSITIVE_MESSAGE_TYPES.has(msg.type) && !isExtensionPageSender(sender)) {
    sendResponse({ ok: false, error: "Unauthorized sender." });
    return false;
  }

  if (msg.type === "SCAN_RESULT") {
    const tabId = sender.tab?.id;
    if (!tabId) return false;
    if ((sender.frameId || 0) !== 0) return false;
    if ((tabFrameRiskUntil.get(tabId) || 0) > Date.now() && msg.data?.level !== "High") return false;
    storeScanResult(tabId, msg.data).catch((error) => console.warn("[ClariFi] Failed to store scan result", error));
    return false;
  }

  if (msg.type === "FRAME_RISK") {
    const tabId = sender.tab?.id;
    if (!tabId || (sender.frameId || 0) === 0 || !ClariFiScoring.shouldIntervenePage(msg.data)) return false;
    const frameResult = {
      ...msg.data,
      frameUrl: msg.data.frameUrl || sender.url || msg.data.url,
      sourceUrl: sender.tab?.url || "",
      frameSource: true,
      scanStatus: "complete",
      timestamp: Date.now(),
    };
    const relayKey = `${tabId}:${frameResult.frameUrl}`;
    const lastRelayedAt = frameRiskRelayCache.get(relayKey) || 0;
    if (Date.now() - lastRelayedAt < FRAME_RISK_DEDUP_MS) return false;
    frameRiskRelayCache.set(relayKey, Date.now());
    if (frameRiskRelayCache.size > 1000) {
      const oldestKey = frameRiskRelayCache.keys().next().value;
      if (oldestKey !== undefined) frameRiskRelayCache.delete(oldestKey);
    }
    tabFrameRiskUntil.set(tabId, Date.now() + 15000);
    storeScanResult(tabId, frameResult).catch((error) => console.warn("[ClariFi] Failed to store frame risk", error));
    chrome.tabs.sendMessage(tabId, { type: "SHOW_FRAME_RISK", data: frameResult }, { frameId: 0 }, () => {
      if (chrome.runtime.lastError) {
        console.debug("[ClariFi] Could not relay embedded-frame warning", chrome.runtime.lastError.message);
      }
    });
    return false;
  }

  if (msg.type === "SCAN_INVALIDATED") {
    const tabId = sender.tab?.id;
    if (!tabId) return false;
    tabScanGenerations.set(tabId, Date.now() * 1000);
    tabFrameRiskUntil.delete(tabId);
    [...frameRiskRelayCache.keys()]
      .filter((key) => key.startsWith(`${tabId}:`))
      .forEach((key) => frameRiskRelayCache.delete(key));
    removeStoredTabResult(tabId);
    chrome.action.setBadgeText({ text: "", tabId });
    return false;
  }

  if (msg.type === "GET_RESULT") {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tabId = tabs[0]?.id;
      sendResponse({ result: tabId ? await getStoredTabResult(tabId) : null });
    });
    return true;
  }

  if (msg.type === "LOG_OVERRIDE") {
    appendAuditEvent({ kind: "override", url: msg.url, score: msg.score, level: msg.level, scamType: msg.scamType });
    sendPrivacySafeTelemetry("warning_action", { action: "proceed", level: msg.level }).catch(() => {});
    sendResponse({ ok: true });
    return true;
  }

  if (msg.type === "SUBMIT_FEEDBACK") {
    getStorage(["clarifiFeedback"]).then(async (existing) => {
      const feedback = Array.isArray(existing.clarifiFeedback) ? existing.clarifiFeedback : [];
      feedback.unshift({ url: sanitizeUrl(msg.url || ""), verdict: msg.verdict, score: msg.score, warningType: msg.warningType, scamType: msg.scamType, at: Date.now() });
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
      sendPrivacySafeTelemetry("warning_feedback", { action: msg.verdict, level: msg.level }).catch(() => {});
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

  if (msg.type === "GET_ACTIVITY") {
    getProtectionActivity().then((activity) => sendResponse({ activity }));
    return true;
  }

  if (msg.type === "GET_ANALYTICS_PREFERENCE") {
    // Mirrors the opt-out default in sendPrivacySafeTelemetry: unset reads as
    // enabled, so the Settings toggle shows the true current state rather than
    // defaulting to an unchecked box that contradicts what's actually happening.
    getStorage([ANALYTICS_ENABLED_KEY]).then((data) => sendResponse({ enabled: data[ANALYTICS_ENABLED_KEY] !== false }));
    return true;
  }

  if (msg.type === "SAVE_ANALYTICS_PREFERENCE") {
    const enabled = msg.enabled === true;
    setStorage({ [ANALYTICS_ENABLED_KEY]: enabled }).then(() => {
      // Opting in retroactively counts the original install and any already-closed
      // days of protection activity, which would otherwise have been dropped while
      // consent did not yet exist.
      if (enabled) {
        reportPendingInstall().catch(() => {});
        reportClosedDayPageCounts().catch(() => {});
      }
      sendResponse({ ok: true, enabled });
    });
    return true;
  }

  if (msg.type === "TRACK_TELEMETRY") {
    sendPrivacySafeTelemetry(cleanTelemetryValue(msg.eventType), msg.params || {})
      .then(sendResponse)
      .catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (msg.type === "GET_CONFIG") {
    getStorage(Object.values(CONFIG_KEYS)).then((config) => sendResponse({
      config: {
        [CONFIG_KEYS.aiEndpoint]: config[CONFIG_KEYS.aiEndpoint] || "",
        [CONFIG_KEYS.aiEnabled]: Boolean(config[CONFIG_KEYS.aiEnabled]),
        [CONFIG_KEYS.backendUrl]: config[CONFIG_KEYS.backendUrl] || "",
        [CONFIG_KEYS.allowDevEndpoints]: Boolean(config[CONFIG_KEYS.allowDevEndpoints]),
        safeBrowsingConfigured: Boolean(config[CONFIG_KEYS.safeBrowsingKey]),
        userTokenConfigured: Boolean(config[CONFIG_KEYS.userToken]),
      },
    }));
    return true;
  }

  if (msg.type === "SAVE_CONFIG") {
    getStorage([CONFIG_KEYS.safeBrowsingKey, CONFIG_KEYS.userToken]).then((existing) => {
      const incoming = msg.config || {};
      const allowDev = Boolean(incoming[CONFIG_KEYS.allowDevEndpoints]);
      const backendUrl = normalizeServiceEndpoint(incoming[CONFIG_KEYS.backendUrl], { allowDev });
      const aiEndpoint = normalizeServiceEndpoint(incoming[CONFIG_KEYS.aiEndpoint], { allowDev });
      const next = {
        [CONFIG_KEYS.aiEndpoint]: aiEndpoint,
        [CONFIG_KEYS.aiEnabled]: ClariFiFeatures.isEnabled("connectedAi") && Boolean(incoming[CONFIG_KEYS.aiEnabled]),
        [CONFIG_KEYS.backendUrl]: backendUrl,
        [CONFIG_KEYS.allowDevEndpoints]: allowDev,
        [CONFIG_KEYS.safeBrowsingKey]: incoming[CONFIG_KEYS.safeBrowsingKey] || existing[CONFIG_KEYS.safeBrowsingKey] || "",
        [CONFIG_KEYS.userToken]: incoming[CONFIG_KEYS.userToken] || existing[CONFIG_KEYS.userToken] || "",
      };
      return setStorage(next);
    }).then(() => sendResponse({ ok: true }));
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
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken, CONFIG_KEYS.allowDevEndpoints]).then(async (config) => {
      const backendUrl = normalizeServiceEndpoint(config[CONFIG_KEYS.backendUrl], { allowDev: Boolean(config[CONFIG_KEYS.allowDevEndpoints]) });
      if (!backendUrl || !config[CONFIG_KEYS.userToken]) {
        sendResponse({ ok: false, error: "Connect a Pro account first." });
        return;
      }
      try {
        const tab = tabs[0];
        const result = tab?.id ? await getStoredTabResult(tab.id) : null;
        const domain = msg.domain || (result?.url ? normalizeHost(result.url) : tab?.url ? normalizeHost(tab.url) : "");
        if (!domain) throw new Error("Unsupported URL");
        const response = await fetch(`${backendUrl}/api/user/blocklist`, {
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
    tabActivityState.delete(tabId);
    tabScanGenerations.set(tabId, Date.now() * 1000);
    removeStoredTabResult(tabId);
    chrome.action.setBadgeText({ text: "", tabId });
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabActivityState.delete(tabId);
  tabScanGenerations.delete(tabId);
  [...frameRiskRelayCache.keys()]
    .filter((key) => key.startsWith(`${tabId}:`))
    .forEach((key) => frameRiskRelayCache.delete(key));
  removeStoredTabResult(tabId);
});

function restrictStorageAccess() {
  try {
    const operation = chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" });
    operation?.catch?.(() => {});
  } catch (_) {}
}

chrome.runtime.onInstalled.addListener((details) => {
  restrictStorageAccess();
  migrateWarningStorage().catch(() => {});
  syncEvent({ eventType: "install", verdict: details.reason, score: 0, level: "Low" }).catch(() => {});
  if (details.reason === "install") {
    setStorage({ [INSTALL_REPORT_PENDING_KEY]: true })
      .then(() => reportPendingInstall())
      .catch(() => {});
    chrome.tabs.create({ url: chrome.runtime.getURL("onboarding.html") });
  }
});

chrome.runtime.onStartup.addListener(() => {
  restrictStorageAccess();
  migrateWarningStorage().catch(() => {});
  syncEvent({ eventType: "session", score: 0, level: "Low" }).catch(() => {});
  reportPendingInstall().catch(() => {});
  reportClosedDayPageCounts().catch(() => {});
});

restrictStorageAccess();
migrateWarningStorage().catch(() => {});
reportPendingInstall().catch(() => {});
reportClosedDayPageCounts().catch(() => {});
