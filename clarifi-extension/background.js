// ClariFi background.js - MV3 service worker
// Owns page results, external lookups, optional AI analysis, and popup requests.

importScripts("vendor/tldts.min.js", "scoring.js", "blocklist-policy.js");

const tabResults = new Map();
const linkIntentResults = new Map();
const tabScanGenerations = new Map();
const tabFrameRiskUntil = new Map();
const frameRiskRelayCache = new Map();
const shortLinkResolutionCache = new Map();
let knownBadDomainsCache = null;
let personalBlocklistCache = null;
const domainReputationCache = new Map();
const LINK_CACHE_TTL_MS = 10 * 60 * 1000;
const PERSONAL_BLOCKLIST_TTL_MS = 5 * 60 * 1000;
const DOMAIN_REPUTATION_TTL_MS = 24 * 60 * 60 * 1000;
const DOMAIN_REPUTATION_NOT_CONFIGURED_TTL_MS = 5 * 60 * 1000;
const FRAME_RISK_DEDUP_MS = 500;

const CONFIG_KEYS = {
  safeBrowsingKey: "clarifiSafeBrowsingKey",
  aiEndpoint: "clarifiAiEndpoint",
  aiEnabled: "clarifiAiEnabled",
  backendUrl: "clarifiBackendUrl",
  userToken: "clarifiUserToken",
  clientId: "clarifiClientId",
};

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
  const sensitiveNames = /^(token|code|access_token|id_token|refresh_token|session|auth|key|api_key|apikey|secret|credential|oauth|state|nonce|sig)$/i;
  try {
    const parsed = new URL(String(url || ""));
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

function linkCacheKey(url, context = {}) {
  try {
    const parsed = new URL(url);
    parsed.hash = "";
    return `${parsed.href}|${context.visibleHost || ""}|${ClariFiScoring.getRegistrableDomain(context.sourceUrl || "")}`;
  } catch (_) {
    return `${String(url || "")}|${context.visibleHost || ""}`;
  }
}

function getCachedLinkIntent(url, context, requireExternal) {
  const cached = linkIntentResults.get(linkCacheKey(url, context));
  if (!cached || cached.expiresAt <= Date.now() || (requireExternal && !cached.externalChecked)) return null;
  return cached.result;
}

function cacheLinkIntent(url, context, result, externalChecked) {
  if (linkIntentResults.size >= 500) {
    const oldestKey = linkIntentResults.keys().next().value;
    if (oldestKey !== undefined) linkIntentResults.delete(oldestKey);
  }
  linkIntentResults.set(linkCacheKey(url, context), {
    result,
    externalChecked,
    expiresAt: Date.now() + LINK_CACHE_TTL_MS,
  });
}

function cacheShortLinkResolution(originalUrl, resolvedUrl, ttl = LINK_CACHE_TTL_MS) {
  if (shortLinkResolutionCache.size >= 500) {
    const oldestKey = shortLinkResolutionCache.keys().next().value;
    if (oldestKey !== undefined) shortLinkResolutionCache.delete(oldestKey);
  }
  shortLinkResolutionCache.set(originalUrl, {
    url: resolvedUrl,
    expiresAt: Date.now() + ttl,
  });
}

async function resolveShortLink(url) {
  if (!ClariFiScoring.isShortenerDomain(url)) return url;
  const cached = shortLinkResolutionCache.get(url);
  if (cached && cached.expiresAt > Date.now()) return cached.url;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 2000);
  try {
    const response = await fetch(url, {
      method: "HEAD",
      redirect: "follow",
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      signal: controller.signal,
    });
    const resolved = response.url && /^https?:/i.test(response.url) ? response.url : url;
    cacheShortLinkResolution(url, resolved);
    return resolved;
  } catch (_) {
    cacheShortLinkResolution(url, url, Math.min(LINK_CACHE_TTL_MS, 60_000));
    return url;
  } finally {
    clearTimeout(timeout);
  }
}

async function scoreLinkIntent(url, context = {}) {
  const includeExternal = context.lookupMode === "preflight" || context.lookupMode === "click";
  const cached = getCachedLinkIntent(url, context, includeExternal);
  if (cached) return cached;

  const resolvedUrl = includeExternal ? await resolveShortLink(url) : url;
  const resolutionSignal = resolvedUrl !== url
    ? ClariFiScoring.makeSignal(
        "resolved-short-link",
        "Low",
        0,
        "Short link resolved",
        `The short link resolves to ${ClariFiScoring.getRegistrableDomain(resolvedUrl)}.`,
        { source: "Pre-click resolver", category: "destination", independent: false }
      )
    : null;
  const knownBad = await checkKnownBadDomains(resolvedUrl);
  const baseScored = ClariFiScoring.scoreInteractionRisk({
    type: context.interactionType === "link_click" ? "link_click" : "link_hover",
    url: context.sourceUrl || "",
    destinationUrl: resolvedUrl,
    visibleText: context.text || "",
    visibleHost: context.visibleHost || "",
    sourceUrl: context.sourceUrl || "",
    localText: context.localContext || "",
    pageType: context.pageType || "generic_page",
    externalSignals: [knownBad, resolutionSignal].filter(Boolean),
  });
  const shouldCheckExternal = includeExternal || baseScored.level !== "Low";
  const externalSignals = shouldCheckExternal
    ? await Promise.all([checkSafeBrowsing(resolvedUrl), checkPersonalBlocklist(resolvedUrl), checkDomainReputation(resolvedUrl)])
    : [];
  const scored = shouldCheckExternal
    ? ClariFiScoring.scoreInteractionRisk({
        type: context.interactionType === "link_click" ? "link_click" : "link_hover",
        url: context.sourceUrl || "",
        destinationUrl: resolvedUrl,
        visibleText: context.text || "",
        visibleHost: context.visibleHost || "",
        sourceUrl: context.sourceUrl || "",
        localText: context.localContext || "",
        pageType: context.pageType || "generic_page",
        externalSignals: [knownBad, resolutionSignal, ...externalSignals].filter(Boolean),
      })
    : baseScored;
  const result = {
    url: resolvedUrl,
    originalUrl: url,
    resolvedUrl: resolvedUrl !== url ? resolvedUrl : "",
    score: scored.score,
    level: scored.level,
    trusted: scored.trusted,
    scamType: scored.scamType,
    signals: scored.signals,
    combination: scored.combination,
    primaryRisk: scored.primaryRisk,
    interactionRisk: scored.interactionRisk,
    recommendation: scored.score >= 60
      ? scored.primaryRisk?.action || "Do not continue unless you can verify the destination independently."
      : scored.score >= 30
        ? scored.primaryRisk?.action || "Pause and verify the real destination before opening."
        : "No major pre-click risk found.",
    checkedAt: Date.now(),
  };
  cacheLinkIntent(url, context, result, shouldCheckExternal);
  if (scored.score >= 25) {
    syncEvent({
      eventType: "preclick",
      url,
      score: scored.score,
      level: result.level,
      scamType: result.scamType,
      warningType: scored.signals?.[0]?.type || "link_check",
      combination: result.combination,
      signals: scored.signals,
    }).catch(() => {});
  }
  if (scored.score >= 30) appendAuditEvent({ kind: "preclick", url, score: scored.score, level: result.level, scamType: result.scamType, warningType: scored.signals?.[0]?.type });
  return result;
}

function getStorage(keys) {
  // Secrets remain background-only. A future credential flow may move short-lived
  // user tokens to chrome.storage.session when browser-restart persistence is unnecessary.
  return new Promise((resolve) => chrome.storage.local.get(keys, resolve));
}

function setStorage(values) {
  return new Promise((resolve) => chrome.storage.local.set(values, resolve));
}

async function loadKnownBadDomains() {
  if (knownBadDomainsCache) return knownBadDomainsCache;
  try {
    const extensionResourceUrl = chrome.runtime.getURL("data/known_bad_domains.json");
    const response = await fetch(extensionResourceUrl);
    if (!response.ok) throw new Error(`HTTP ${response.status} loading ${extensionResourceUrl}`);
    const data = await response.json();
    knownBadDomainsCache = {
      ...data,
      compiled: ClariFiBlocklist.compileBlocklist(data),
    };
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
    const { compiled } = await loadKnownBadDomains();
    const match = ClariFiBlocklist.findMatch(host, compiled);
    if (!match) {
      return {
        source: "Known bad domains",
        level: "Low",
        label: "No local blocklist match",
        detail: "The bundled exact-host blocklist did not match this destination.",
        score: 0,
      };
    }
    return {
      source: "Known bad domains",
      level: "High",
      label: "Local blocklist match",
      detail: `${match.scope === "exact-host" ? "Host" : "Domain"} matched local blocklist entry: ${match.match}.`,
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
    const endpoint = `https://safebrowsing.googleapis.com/v5/urls:search?key=${encodeURIComponent(apiKey)}&urls=${encodeURIComponent(url)}`;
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

  const config = await getStorage([CONFIG_KEYS.backendUrl, CONFIG_KEYS.userToken]);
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
  const backendUrl = String(config[CONFIG_KEYS.backendUrl] || "https://clarifihq.com").replace(/\/$/, "");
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

  const cacheValid = Boolean(personalBlocklistCache && personalBlocklistCache.expiresAt > Date.now());
  let data = cacheValid ? personalBlocklistCache.data : null;
  try {
    if (!data) {
      const response = await fetch(`${config[CONFIG_KEYS.backendUrl].replace(/\/$/, "")}/api/user/blocklist`, {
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
  return {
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
}

function updateBadge(tabId, result) {
  const color = result.level === "High" ? "#d93025" : result.level === "Medium" ? "#e37400" : "#188038";
  const text = result.level === "High" ? "!" : result.level === "Medium" ? "~" : "";
  chrome.action.setBadgeBackgroundColor({ color, tabId });
  chrome.action.setBadgeText({ text, tabId });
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
    getStorage(Object.values(CONFIG_KEYS)).then((config) => sendResponse({
      config: {
        [CONFIG_KEYS.aiEndpoint]: config[CONFIG_KEYS.aiEndpoint] || "",
        [CONFIG_KEYS.aiEnabled]: Boolean(config[CONFIG_KEYS.aiEnabled]),
        [CONFIG_KEYS.backendUrl]: config[CONFIG_KEYS.backendUrl] || "",
        safeBrowsingConfigured: Boolean(config[CONFIG_KEYS.safeBrowsingKey]),
        userTokenConfigured: Boolean(config[CONFIG_KEYS.userToken]),
      },
    }));
    return true;
  }

  if (msg.type === "SAVE_CONFIG") {
    getStorage([CONFIG_KEYS.safeBrowsingKey, CONFIG_KEYS.userToken]).then((existing) => {
      const incoming = msg.config || {};
      const next = {
        [CONFIG_KEYS.aiEndpoint]: incoming[CONFIG_KEYS.aiEndpoint] || "",
        [CONFIG_KEYS.aiEnabled]: Boolean(incoming[CONFIG_KEYS.aiEnabled]),
        [CONFIG_KEYS.backendUrl]: incoming[CONFIG_KEYS.backendUrl] || "",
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
    tabScanGenerations.set(tabId, Date.now() * 1000);
    removeStoredTabResult(tabId);
    chrome.action.setBadgeText({ text: "", tabId });
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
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
  syncEvent({ eventType: "install", verdict: details.reason, score: 0, level: "Low" }).catch(() => {});
  if (details.reason === "install") {
    chrome.tabs.create({ url: chrome.runtime.getURL("onboarding.html") });
  }
});

chrome.runtime.onStartup.addListener(() => {
  restrictStorageAccess();
  syncEvent({ eventType: "session", score: 0, level: "Low" }).catch(() => {});
});

restrictStorageAccess();
