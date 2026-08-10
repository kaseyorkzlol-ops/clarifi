// ClariFi content.js - pre-click and high-risk action protection.

(function () {
  const IS_TOP_FRAME = window === window.top;
  const DOWNLOAD_FILE_EXT_PATTERN = /\.(?:exe|msi|dmg|pkg|apk|crx|zip)(?:$|[?#])/i;

  const SENSITIVE_FORM_FIELDS = [
    /social\s*security/i,
    /\bssn\b/i,
    /credit\s*card/i,
    /card\s*number/i,
    /\bcvv\b/i,
    /routing\s*(number)?/i,
    /bank\s*account/i,
    /\bpin\s*(number)?\b/i,
    /password/i,
    /passcode/i,
    /one[-\s]?time\s+code/i,
    /mother'?s\s+maiden/i,
  ];

  let muted = false;
  let scanTimer = null;
  let scanIdleHandle = null;
  let scanIdleFallbackTimer = false;
  let scanGeneration = 0;
  let lastUrl = location.href;
  let computedStyleCache = new WeakMap();
  let elementRectCache = new WeakMap();
  let approvedInputs = new WeakMap();
  let approvedForms = new WeakMap();
  const approvedLinks = new WeakSet();
  const approvedControls = new WeakSet();
  const pendingLinks = new WeakSet();
  const frameRiskBuffer = new Map();
  let activePageIntervention = null;
  let pageInterventionBypassed = false;
  let promptedInterventionKey = "";
  let quietMode = true;
  let lowRiskSuppressedOnSite = false;
  const CLARIFI_OWNER_ATTR = "data-clarifi-owner";
  const CLARIFI_FLAG_ATTR = "data-clarifi-flag";
  const CLARIFI_OWNER_TOKEN_ATTR = "data-clarifi-owner-token";
  // TODO: Move warning UI into Shadow DOM when the UI layer is refactored.
  const CLARIFI_UI_TOKEN = (() => {
    try {
      const bytes = new Uint32Array(4);
      crypto.getRandomValues(bytes);
      return [...bytes].map((part) => part.toString(36)).join("-");
    } catch (_) {
      return `clarifi-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
    }
  })();
  const PREFERENCE_KEYS = {
    quietMode: "clarifiQuietMode",
    suppressedSites: "clarifiLowRiskSuppressedSites",
  };
  const SESSION_SNOOZE_PREFIX = "snooze:";
  let siteSnoozed = false;
  let snoozeStateLoaded = false;
  let snoozeStateHost = "";
  const APPROVAL_TTL_MS = 60000;
  const MAX_VISUAL_DESCENDANTS = 80;
  const MAX_OVERLAY_CANDIDATES = 8;
  const MAX_PERMISSION_CANDIDATES = 12;
  const MAX_TOP_LEVEL_CANDIDATES = 48;
  const TEXT_NODE = 3;
  const ELEMENT_NODE = 1;

  function ensureStyles() {
    if (getOwnedElementById("clarifi-styles")) return;
    const style = document.createElement("style");
    style.id = "clarifi-styles";
    markClariFiOwned(style);
    const owned = `[${CLARIFI_OWNER_ATTR}="${CSS.escape(CLARIFI_UI_TOKEN)}"]`;
    const flagged = `[${CLARIFI_OWNER_TOKEN_ATTR}="${CSS.escape(CLARIFI_UI_TOKEN)}"][${CLARIFI_FLAG_ATTR}]`;
    style.textContent = `
      ${flagged}.clarifi-flagged {
        outline: 2px solid transparent;
        outline-offset: 3px;
        position: relative;
        cursor: pointer;
        transition: outline-color .2s, background-color .2s;
      }
      ${flagged}.clarifi-risk-high {
        outline-color: #d93025 !important;
        background-color: rgba(217,48,37,.06) !important;
      }
      ${flagged}.clarifi-risk-medium {
        outline-color: #e37400 !important;
        background-color: rgba(227,116,0,.05) !important;
      }
      ${flagged}.clarifi-risk-low {
        outline-color: #188038 !important;
        background-color: rgba(24,128,56,.04) !important;
      }
      ${flagged}.clarifi-flagged::after {
        content: attr(data-clarifi-risk);
        position: absolute;
        top: -10px;
        right: 6px;
        z-index: 2147483646;
        border-radius: 10px;
        padding: 2px 7px;
        background: #1a1a2e;
        color: #fff;
        font: 700 9px/1.3 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
        letter-spacing: 0;
        pointer-events: none;
        text-transform: uppercase;
      }
      ${flagged}.clarifi-risk-high::after { background:#d93025; }
      ${flagged}.clarifi-risk-medium::after { background:#e37400; content:"Caution"; }
      ${flagged}.clarifi-risk-low::after { background:#188038; content:"Note"; }
      ${flagged}.clarifi-muted { outline-color: transparent !important; background: transparent !important; }
      ${flagged}.clarifi-muted::after { display:none; }
      ${owned}#clarifi-tooltip {
        position: fixed;
        z-index: 2147483647;
        max-width: 340px;
        border-radius: 10px;
        padding: 12px 14px;
        background: #151622;
        color: #e8eaf0;
        box-shadow: 0 8px 32px rgba(0,0,0,.32);
        font: 13px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
        pointer-events: none;
        opacity: 0;
        transform: translateY(4px);
        transition: opacity .15s, transform .15s;
      }
      ${owned}#clarifi-tooltip.visible { opacity: 1; transform: translateY(0); }
      ${owned}#clarifi-tooltip strong {
        display:block;
        margin-bottom:4px;
        color:#4fc3f7;
        font-size:12px;
        text-transform:uppercase;
        letter-spacing:0;
      }
      ${owned}.clarifi-preview-url {
        color: #9ea3b8;
        display: block;
        max-width: 312px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
        margin-top: 4px;
      }
      ${owned}#clarifi-link-sticky {
        position: fixed;
        z-index: 2147483647;
        right: 18px;
        bottom: 18px;
        width: min(380px, calc(100vw - 28px));
        border: 1px solid rgba(255, 167, 38, .42);
        border-radius: 12px;
        background: #151622;
        color: #e8eaf0;
        box-shadow: 0 18px 60px rgba(0,0,0,.36);
        padding: 14px 16px;
        font: 13px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      }
      ${owned}#clarifi-link-sticky strong {
        display:block;
        margin: 0 26px 5px 0;
        color:#ffa726;
        font-size:12px;
        text-transform:uppercase;
      }
      ${owned}#clarifi-link-sticky p { margin:0; color:#cbd1df; }
      ${owned}#clarifi-link-sticky.clarifi-sticky-high {
        border: 2px solid rgba(239,83,80,.78);
        box-shadow: 0 18px 60px rgba(217,48,37,.3);
      }
      ${owned}#clarifi-link-sticky.clarifi-sticky-high strong { color:#ff8f8b; }
      ${owned}#clarifi-link-sticky button {
        position:absolute;
        top:8px;
        right:9px;
        width:24px;
        height:24px;
        border:0;
        border-radius:50%;
        background:rgba(255,255,255,.08);
        color:#e8eaf0;
        cursor:pointer;
      }
      ${owned}#clarifi-shield {
        position: fixed;
        inset: 0;
        z-index: 2147483647;
        display: none;
        align-items: center;
        justify-content: center;
        background: rgba(10, 11, 18, .72);
        font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      }
      ${owned}#clarifi-shield.visible { display: flex; }
      ${owned}.clarifi-modal {
        width: min(420px, calc(100vw - 28px));
        border: 1px solid rgba(255,255,255,.12);
        border-radius: 12px;
        background: #151622;
        color: #e8eaf0;
        box-shadow: 0 22px 80px rgba(0,0,0,.38);
        padding: 18px;
      }
      ${owned}.clarifi-modal h2 {
        margin: 0 0 8px;
        font-size: 18px;
        line-height: 1.2;
      }
      ${owned}.clarifi-modal p { margin: 0 0 12px; color: #aab1c4; }
      ${owned}.clarifi-modal .clarifi-modal-guidance { color: #e8eaf0; font-weight: 650; }
      ${owned}.clarifi-modal-label { display:block; margin: 12px 0 4px; color:#8f97aa; font-size:10px; font-weight:800; text-transform:uppercase; }
      ${owned}.clarifi-modal-details { margin: 10px 0; color:#8f97aa; font-size:11px; }
      ${owned}.clarifi-modal-details summary { cursor:pointer; font-weight:750; }
      ${owned}.clarifi-modal ul { margin: 0 0 14px 18px; padding: 0; color: #cbd1df; }
      ${owned}.clarifi-modal li { margin: 4px 0; }
      ${owned}.clarifi-modal-actions { display: flex; gap: 8px; justify-content: flex-end; }
      ${owned}.clarifi-modal button {
        border-radius: 8px;
        border: 1px solid rgba(255,255,255,.12);
        padding: 8px 10px;
        font-weight: 800;
        cursor: pointer;
      }
      ${owned}.clarifi-cancel { background: #25273b; color: #e8eaf0; }
      ${owned}.clarifi-proceed { background: rgba(217,48,37,.14); color: #ff8f8b; }
      ${owned}.clarifi-warning-feedback {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 7px;
        margin-top: 13px;
        padding-top: 12px;
        border-top: 1px solid rgba(255,255,255,.09);
      }
      ${owned}.clarifi-warning-feedback span {
        grid-column: 1 / -1;
        color: #9ea3b8;
        font-size: 11px;
      }
      ${owned}.clarifi-warning-feedback button {
        padding: 6px 8px;
        background: #22243a;
        color: #cbd1df;
        font-size: 11px;
      }
      ${owned}#clarifi-page-warning {
        position: fixed;
        z-index: 2147483647;
        top: 18px;
        left: 50%;
        width: min(460px, calc(100vw - 28px));
        transform: translateX(-50%);
        border: 1px solid rgba(255, 143, 139, .42);
        border-radius: 12px;
        background: #151622;
        color: #e8eaf0;
        box-shadow: 0 18px 60px rgba(0,0,0,.36);
        padding: 14px 16px;
        font: 13px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      }
      ${owned}#clarifi-page-warning strong {
        display: block;
        margin: 0 26px 6px 0;
        color: #ff8f8b;
        font-size: 13px;
        text-transform: uppercase;
      }
      ${owned}#clarifi-page-warning p { margin: 0 0 8px; color: #cbd1df; }
      ${owned}#clarifi-page-warning ul { margin: 0; padding: 0 0 0 18px; color: #aab1c4; }
      ${owned}#clarifi-page-warning button {
        position: absolute;
        top: 9px;
        right: 10px;
        width: 26px;
        height: 26px;
        border: 0;
        border-radius: 50%;
        background: rgba(255,255,255,.08);
        color: #e8eaf0;
        cursor: pointer;
        font-size: 16px;
        line-height: 1;
      }
      ${owned}#clarifi-danger-frame {
        position: fixed;
        inset: 0;
        z-index: 2147483645;
        border: 5px solid rgba(217,48,37,.9);
        box-shadow: inset 0 0 32px rgba(217,48,37,.28);
        pointer-events: none;
      }
      @media (prefers-reduced-motion: reduce) {
        ${flagged}.clarifi-flagged, ${owned}#clarifi-tooltip { transition: none !important; }
      }
    `;
    document.head.appendChild(style);
  }

  function clearFlags() {
    document.querySelectorAll(`[${CLARIFI_OWNER_TOKEN_ATTR}="${CSS.escape(CLARIFI_UI_TOKEN)}"][${CLARIFI_FLAG_ATTR}]`).forEach((node) => {
      node.classList.remove("clarifi-flagged", "clarifi-risk-high", "clarifi-risk-medium", "clarifi-risk-low", "clarifi-muted");
      delete node.dataset.clarifiFlag;
      delete node.dataset.clarifiRisk;
      delete node.dataset.clarifiReason;
      node.removeAttribute(CLARIFI_FLAG_ATTR);
      node.removeAttribute(CLARIFI_OWNER_TOKEN_ATTR);
    });
  }

  function clearPassiveArtifacts() {
    clearFlags();
    getOwnedElementById("clarifi-tooltip")?.classList.remove("visible");
    getOwnedElementById("clarifi-shield")?.classList.remove("visible");
    getOwnedElementById("clarifi-page-warning")?.remove();
    getOwnedElementById("clarifi-link-sticky")?.remove();
    getOwnedElementById("clarifi-danger-frame")?.remove();
    activePageIntervention = null;
    pageInterventionBypassed = false;
    promptedInterventionKey = "";
    frameRiskBuffer.clear();
  }

  function visibleText(node) {
    if (!node) return "";
    if (node.matches?.("input,textarea,select,option")) return "";
    return boundedVisibleText(node, 1600);
  }

  function shouldSkipEvidenceNode(node) {
    if (!node) return true;
    const element = node.nodeType === ELEMENT_NODE ? node : node.parentElement;
    if (!element) return true;
    if (isClariFiUiElement(element) || isDemoOrExampleElement(element)) return true;
    if (element.matches?.("script,style,noscript,template,input,textarea,select,option")) return true;
    if (element.hidden || element.getAttribute?.("aria-hidden") === "true") return true;
    return false;
  }

  function boundedVisibleText(root, maxLength = 2200, maxNodes = 260) {
    if (!root || shouldSkipEvidenceNode(root)) return "";
    const pieces = [];
    let visited = 0;
    const push = (value) => {
      if (!value || pieces.join(" ").length >= maxLength) return;
      pieces.push(String(value));
    };
    if (root.nodeType === TEXT_NODE) {
      push(root.textContent || "");
    } else {
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT, {
        acceptNode(candidate) {
          if (++visited > maxNodes) return NodeFilter.FILTER_REJECT;
          if (shouldSkipEvidenceNode(candidate)) return NodeFilter.FILTER_REJECT;
          if (candidate.nodeType === ELEMENT_NODE) return NodeFilter.FILTER_SKIP;
          return NodeFilter.FILTER_ACCEPT;
        },
      });
      let current;
      while ((current = walker.nextNode()) && pieces.join(" ").length < maxLength && visited <= maxNodes) {
        push(current.textContent || "");
      }
    }
    return pieces.join(" ").replace(/\s+/g, " ").trim().slice(0, maxLength);
  }

  function isClariFiUiElement(node) {
    return Boolean(node?.closest?.(ownedSelector()));
  }

  function isDemoOrExampleElement(node) {
    if (!isTrustedClariFiDemoOrigin()) return false;
    return Boolean(node?.closest?.("[data-clarifi-demo='true'],[data-clarifi-example='true']"));
  }

  function ownedSelector() {
    return `[${CLARIFI_OWNER_ATTR}="${CSS.escape(CLARIFI_UI_TOKEN)}"]`;
  }

  function markClariFiOwned(node) {
    node?.setAttribute?.(CLARIFI_OWNER_ATTR, CLARIFI_UI_TOKEN);
    return node;
  }

  function getOwnedElementById(id) {
    return [...document.querySelectorAll(`#${CSS.escape(id)}`)].find((node) => node.getAttribute(CLARIFI_OWNER_ATTR) === CLARIFI_UI_TOKEN) || null;
  }

  function isTrustedClariFiDemoOrigin() {
    const host = currentHost();
    return host === "clarifihq.com" || host.endsWith(".clarifihq.com") || host === "localhost" || host === "127.0.0.1";
  }

  function evidenceText(node, maxLength = 1600) {
    if (!node || isClariFiUiElement(node) || isDemoOrExampleElement(node)) return "";
    return boundedVisibleText(node, maxLength);
  }

  function readableUrlTokens(value) {
    const raw = String(value || "");
    if (!raw || raw.startsWith("data:")) return "";
    try {
      const decoded = decodeURIComponent(raw);
      const url = new URL(decoded, location.href);
      return `${url.hostname} ${url.pathname} ${url.search}`
        .replace(/\.[a-z0-9]{2,5}(?=$|[?#])/gi, " ")
        .replace(/[-_/?.=&%+]+/g, " ");
    } catch (_) {
      try {
        return decodeURIComponent(raw).replace(/[-_/?.=&%+]+/g, " ");
      } catch (__) {
        return raw.replace(/[-_/?.=&%+]+/g, " ");
      }
    }
  }

  function visualEvidenceText(node, maxLength = 2200) {
    if (!node || isClariFiUiElement(node) || isDemoOrExampleElement(node)) return "";
    const pieces = [evidenceText(node, maxLength)];
    const descendants = node.querySelectorAll
      ? node.querySelectorAll("img,svg,canvas,video,source,[aria-label],[title],[role='img'],button,[role='button'],input,textarea,select")
      : null;
    const inspectElement = (el) => {
      if (isClariFiUiElement(el) || isDemoOrExampleElement(el)) return;
      [
        "alt",
        "aria-label",
        "title",
        "placeholder",
        "src",
        "currentSrc",
        "data-src",
        "data-original",
        "href",
      ].forEach((attr) => {
        const value = attr === "currentSrc" ? el.currentSrc : el.getAttribute?.(attr);
        if (!value) return;
        pieces.push(attr.includes("src") || attr === "href" ? readableUrlTokens(value) : value);
      });
      try {
        const style = getComputedStyle(el);
        const background = style.backgroundImage || "";
        if (background && background !== "none") {
          [...background.matchAll(/url\(["']?([^"')]+)["']?\)/gi)].forEach((match) => pieces.push(readableUrlTokens(match[1])));
        }
      } catch (_) {}
    };
    inspectElement(node);
    for (let index = 0; descendants && index < descendants.length && index < MAX_VISUAL_DESCENDANTS; index += 1) {
      inspectElement(descendants[index]);
    }
    return pieces.join(" ").replace(/\s+/g, " ").trim().slice(0, maxLength);
  }

  function hasVisualSurface(el) {
    if (!el || isClariFiUiElement(el) || isDemoOrExampleElement(el)) return false;
    const rect = el.getBoundingClientRect?.();
    const viewportArea = Math.max(1, window.innerWidth * window.innerHeight);
    const areaRatio = rect ? (Math.max(0, rect.width) * Math.max(0, rect.height)) / viewportArea : 0;
    const visualNode = el.matches?.("img,svg,canvas,video,[role='img']") ||
      el.querySelector?.("img,svg,canvas,video,[role='img']");
    let hasBackgroundImage = false;
    try {
      hasBackgroundImage = /url\(/i.test(getComputedStyle(el).backgroundImage || "");
    } catch (_) {}
    return Boolean(visualNode || hasBackgroundImage || areaRatio > 0.35);
  }

  function refreshPreferences() {
    chrome.storage.sync.get([PREFERENCE_KEYS.quietMode, PREFERENCE_KEYS.suppressedSites], (data) => {
      quietMode = data[PREFERENCE_KEYS.quietMode] !== false;
      const sites = Array.isArray(data[PREFERENCE_KEYS.suppressedSites])
        ? data[PREFERENCE_KEYS.suppressedSites]
        : [];
      lowRiskSuppressedOnSite = sites.includes(currentHost());
      if (quietMode || lowRiskSuppressedOnSite || ClariFiScoring.isTrusted(location.href)) {
        document.querySelectorAll(`[${CLARIFI_OWNER_TOKEN_ATTR}="${CSS.escape(CLARIFI_UI_TOKEN)}"][${CLARIFI_FLAG_ATTR}].clarifi-risk-low`).forEach((node) => {
          node.classList.remove("clarifi-flagged", "clarifi-risk-low");
          delete node.dataset.clarifiFlag;
          delete node.dataset.clarifiRisk;
          delete node.dataset.clarifiReason;
        });
      }
    });
  }

  function closestMeaningfulContainer(node) {
    return node?.closest?.("form,[role='dialog'],dialog,.modal,.checkout,.login,.card,article,section,tr,li,div[data-testid],div[role='article'],div[jscontroller]") || node || document.body;
  }

  function localContextFor(node) {
    if (node?.closest?.("a[href]") && currentHost().endsWith("google.com") && location.pathname === "/search") {
      const resultContainer = node.closest(".MjjYud,.g,[data-snhf]") || node.parentElement?.parentElement || node.parentElement;
      return visibleText(resultContainer).slice(0, 600);
    }
    if (node?.closest?.("a[href]") && (currentHost() === "youtube.com" || currentHost().endsWith(".youtube.com"))) {
      const videoContainer = node.closest("ytd-rich-item-renderer,ytd-video-renderer,ytd-grid-video-renderer,ytd-compact-video-renderer,ytd-ad-slot-renderer,ytd-display-ad-renderer");
      return visibleText(videoContainer || node).slice(0, 600);
    }
    const container = closestMeaningfulContainer(node);
    return visibleText(container).slice(0, 1200);
  }

  function currentPageType(pageText = "", additionalDomHint = "") {
    const domHints = [
      document.querySelector("[role='grid']") ? "role=grid" : "",
      document.querySelector("[role='main']") ? "role=main" : "",
      document.querySelector("[role='dialog'], dialog, [aria-modal='true']") ? "role=dialog" : "",
      document.querySelector("article,[itemtype*='Article'],main article") ? "article" : "",
      document.querySelector("meta[property='og:type'][content='article']") ? "published article" : "",
      document.querySelector("form") ? "<form" : "",
      document.querySelector("input[type='password']") ? "password" : "",
      document.querySelector("[aria-label*='message body' i]") ? "aria-label=message body" : "",
      document.querySelector("[data-message-id]") ? "data-message-id" : "",
      additionalDomHint,
    ].filter(Boolean).join(" ");
    return ClariFiScoring.detectPageType({
      url: location.href,
      title: document.title,
      text: pageText,
      dom: domHints,
    });
  }

  function currentHost() {
    return location.hostname.replace(/^www\./, "").toLowerCase();
  }

  function snoozeKeyForHost(host = currentHost()) {
    return host ? `${SESSION_SNOOZE_PREFIX}${host}` : "";
  }

  function refreshSessionSnooze(callback) {
    const host = currentHost();
    const key = snoozeKeyForHost(host);
    if (!key || !chrome.storage?.session) {
      siteSnoozed = false;
      snoozeStateLoaded = true;
      snoozeStateHost = host;
      callback?.();
      return;
    }
    chrome.storage.session.get([key], (data) => {
      siteSnoozed = Boolean(data?.[key]);
      snoozeStateLoaded = true;
      snoozeStateHost = host;
        if (siteSnoozed) {
          clearPassiveArtifacts();
        }
      callback?.();
    });
  }

  function isPassiveSurface(pageType = currentPageType()) {
    const host = currentHost();
    return (
      ClariFiScoring.isPassivePageType(pageType) ||
      host === "mail.google.com" ||
      (host.endsWith("google.com") && location.pathname === "/search") ||
      host === "reddit.com" ||
      host.endsWith(".reddit.com") ||
      host === "x.com" ||
      host === "twitter.com" ||
      host === "discord.com" ||
      host === "slack.com" ||
      host.endsWith(".slack.com")
    );
  }

  function debugScan(payload) {
    if (chrome.runtime?.getManifest?.().update_url !== undefined) return;
    console.debug("[ClariFi]", payload);
  }

  function fieldLabel(el) {
    return [
      el.placeholder,
      el.name,
      el.id,
      el.getAttribute("aria-label"),
      visibleText(el.closest("label")),
      el.id ? visibleText(document.querySelector(`label[for="${CSS.escape(el.id)}"]`)) : "",
    ].filter(Boolean).join(" ");
  }

  function normalizeHost(url) {
    return ClariFiScoring.normalizeHost(url);
  }

  function visibleHostFromText(text) {
    const raw = String(text || "").trim();
    const explicit = raw.match(/(?:https?:\/\/|www\.)([a-z0-9.-]+\.[a-z]{2,})(?:[/:?#]|$)/i);
    if (explicit) return explicit[1].replace(/^www\./, "").toLowerCase();
    const match = raw.length <= 80 && raw.match(/^@?([a-z0-9-]+\.[a-z]{2,})(?:[/#?][^\s]*)?$/i);
    return match ? match[1].replace(/^www\./, "").toLowerCase() : "";
  }

  function inlineRiskLabel(level) {
    return level === "High" ? "High risk" : level === "Medium" ? "Caution" : "Note";
  }

  function flagNode(flags, node, signal) {
    if (!node || node.getAttribute(CLARIFI_OWNER_TOKEN_ATTR) === CLARIFI_UI_TOKEN) return;
    if (
      signal.level === "Low" &&
      (quietMode || lowRiskSuppressedOnSite || ClariFiScoring.isTrusted(location.href))
    ) return;
    const text = visibleText(node).slice(0, 120);
    const flag = { ...signal, risk: signal.level, reason: signal.detail || signal.reason, text: signal.text || text };
    flags.push(flag);
    node.dataset.clarifiFlag = signal.type;
    node.dataset.clarifiRisk = inlineRiskLabel(signal.level);
    node.dataset.clarifiReason = signal.detail || signal.reason;
    node.setAttribute(CLARIFI_OWNER_TOKEN_ATTR, CLARIFI_UI_TOKEN);
    node.setAttribute(CLARIFI_FLAG_ATTR, signal.type);
    node.classList.add("clarifi-flagged", `clarifi-risk-${signal.level.toLowerCase()}`);
    if (muted) node.classList.add("clarifi-muted");
  }

  function closestOwnedFlag(node) {
    const flagged = node?.closest?.(".clarifi-flagged");
    return flagged?.getAttribute?.(CLARIFI_OWNER_TOKEN_ATTR) === CLARIFI_UI_TOKEN &&
      flagged?.hasAttribute?.(CLARIFI_FLAG_ATTR)
      ? flagged
      : null;
  }

  function isOverlayLikeElement(el) {
    if (!el || isClariFiUiElement(el) || isDemoOrExampleElement(el)) return false;
    let style = computedStyleCache.get(el);
    if (!style) {
      style = getComputedStyle(el);
      computedStyleCache.set(el, style);
    }
    let rect = elementRectCache.get(el);
    if (!rect) {
      rect = el.getBoundingClientRect();
      elementRectCache.set(el, rect);
    }
    const viewportArea = Math.max(1, window.innerWidth * window.innerHeight);
    const areaRatio = (Math.max(0, rect.width) * Math.max(0, rect.height)) / viewportArea;
    const fixedOrSticky = style.position === "fixed" || style.position === "sticky";
    const highZ = Number.parseInt(style.zIndex || "0", 10) >= 100;
    const semanticModal = el.matches("dialog,[role='dialog'],[aria-modal='true'],.modal,.popup,.overlay,.interstitial,[class*='modal'],[class*='popup'],[class*='overlay']");
    const centeredModal = rect.width >= 240 && rect.height >= 80 && rect.left > 40 && rect.right < window.innerWidth - 40;
    return (fixedOrSticky || semanticModal) && (highZ || semanticModal) && (areaRatio > 0.08 || centeredModal);
  }

  function hasScarewareActionPattern(text) {
    const normalized = String(text || "").replace(/\s+/g, " ");
    const securityClaim = /virus|viruses|malware|infected|virus threat|compromised websites?|security warning|safety warning|security vulnerability|known vulnerabilities?|out of date|outdated|browser locked/i.test(normalized);
    const forcedAction = /run (?:a )?(?:quick|security|virus|malware) scan|scan now|download|install|update now|remove|clean|call (?:now|support)|enable notifications?|click allow|\bproceed\b|renew (?:now|your (?:subscription|protection))|activate protection|fix now|resolve now/i.test(normalized);
    return securityClaim && forcedAction;
  }

  function collectPopupCandidates({ sparsePage = false } = {}) {
    const candidates = new Set();
    const overlayNodes = document.querySelectorAll("[role='dialog'],dialog,.modal,.popup,.overlay,.interstitial,[aria-modal='true'],[class*='modal'],[class*='popup'],[class*='overlay']");
    for (let index = 0; index < overlayNodes.length && candidates.size < MAX_OVERLAY_CANDIDATES; index += 1) {
      const el = overlayNodes[index];
      if (!isClariFiUiElement(el) && !isDemoOrExampleElement(el)) candidates.add(el);
    }
    const bodyChildren = document.body?.children || [];
    for (let index = 0; index < bodyChildren.length && candidates.size < MAX_OVERLAY_CANDIDATES; index += 1) {
      const el = bodyChildren[index];
      if (isOverlayLikeElement(el)) candidates.add(el);
    }
    if (sparsePage && document.body) {
      const bodyText = visualEvidenceText(document.body, 2200);
      if (hasScarewareActionPattern(bodyText)) candidates.add(document.body);
    }
    return [...candidates].filter((el) => {
      const text = visualEvidenceText(el, 2200);
      const sparseScareware = sparsePage && el === document.body && hasScarewareActionPattern(text);
      return text.length >= 12 && (isOverlayLikeElement(el) || sparseScareware || hasVisualSurface(el)) && /allow|robot|captcha|human verification|suspicious traffic|ddos[-\s]?guard|notification|vpn|download|install|update now|out of date|outdated|known vulnerabilities?|virus|viruses|malware|infected|support|remote access|call now|gift card|wire transfer|crypto|browser locked|security warning|safety warning|quick scan/i.test(text);
    }).slice(0, MAX_OVERLAY_CANDIDATES);
  }

  function hasPermissionActionControl(el) {
    const container = closestMeaningfulContainer(el);
    const controls = container.querySelectorAll("button,[role='button'],input[type='button'],input[type='submit']");
    for (let index = 0; index < controls.length && index < 24; index += 1) {
      const control = controls[index];
      if (!isClariFiUiElement(control) && !isDemoOrExampleElement(control) &&
        /\b(?:allow|enable notifications?|continue|verify|start|watch|unlock|open|scan|check)\b/i.test(visualEvidenceText(control, 500))) return true;
    }
    return false;
  }

  function permissionCandidateContext(el) {
    const container = closestMeaningfulContainer(el);
    if (!container || container === el) return visualEvidenceText(el, 2200);
    return [visualEvidenceText(el, 1800), visualEvidenceText(container, 2400)].filter(Boolean).join(" ");
  }

  function collectPermissionTrapCandidates({ pageType, sparsePage }) {
    const candidates = new Set();
    const nodes = document.querySelectorAll("h1,h2,h3,p,main,[role='main'],section,[role='dialog'],dialog");
    for (let index = 0; index < nodes.length && index < MAX_PERMISSION_CANDIDATES; index += 1) {
      const el = nodes[index];
      if (isClariFiUiElement(el) || isDemoOrExampleElement(el)) continue;
      const text = visualEvidenceText(el, 1800);
      const contextText = permissionCandidateContext(el).slice(0, 2600);
      const overlayLike = isOverlayLikeElement(el);
      const actionControl = hasPermissionActionControl(el);
      if (text && ClariFiScoring.shouldEvaluatePermissionTrap({
        localText: contextText,
        pageType,
        overlayLike,
        sparsePage,
        actionControl,
      })) candidates.add(el);
    }
    if (document.body && !isPassiveSurface(pageType)) {
      const bodyText = visualEvidenceText(document.body, 4000);
      if (ClariFiScoring.hasNotificationPermissionTrap(bodyText, { sparsePage, pageType })) candidates.add(document.body);
    }
    return [...candidates]
      .sort((a, b) => visibleText(a).length - visibleText(b).length)
      .filter((el, index, all) => !all.slice(0, index).some((smaller) => el.contains(smaller)))
      .slice(0, 3);
  }

  function hasClearDismissal(el) {
    const controls = [...el.querySelectorAll("button,[role='button'],a[href]")];
    return controls.some((control) => /^(x|close|cancel|dismiss|no thanks|not now|skip)$/i.test(visibleText(control)) || /close|dismiss/i.test(control.getAttribute("aria-label") || ""));
  }

  function flagOpaqueActionLinks(flags, passiveSurface) {
    if (passiveSurface) return;
    const anchors = document.querySelectorAll("a[href]");
    let examined = 0;
    for (let index = 0; index < anchors.length && examined < 60; index += 1) {
      const anchor = anchors[index];
      if (!anchor.href?.startsWith("http") || !/\b(?:watch|play|stream)\b/i.test(visibleText(anchor))) continue;
      examined += 1;
      const result = localLinkResult(anchor);
      if (!ClariFiScoring.shouldShowRiskIndicator(result)) continue;
      const signal = result.signals?.find((item) => item.type === "opaque-destination");
      if (signal) flagNode(flags, anchor, signal);
    }
  }

  function shouldSkipFrameScan() {
    if (IS_TOP_FRAME) return false;
    if (location.href === "about:blank" && !document.body?.textContent?.trim()) return true;
    const root = document.documentElement;
    if (!root || root.hidden || root.getAttribute("aria-hidden") === "true") return true;
    const interactive = document.querySelector("a[href],button,[role='button'],input,form,[role='dialog'],dialog");
    return !interactive && (document.body?.textContent || "").trim().length < 80;
  }

  function scanPage() {
    if (shouldSkipFrameScan()) return;
    if (!snoozeStateLoaded || snoozeStateHost !== currentHost()) {
      refreshSessionSnooze(() => {
        if (!siteSnoozed) scanPage();
      });
      return;
    }
    if (siteSnoozed) {
      clearPassiveArtifacts();
      debugScan({
        pageType: "session_snoozed",
        scanStatus: "skipped",
        reason: "Site is snoozed in chrome.storage.session.",
      });
      return;
    }
    const scanId = (Date.now() * 1000) + (++scanGeneration % 1000);
    computedStyleCache = new WeakMap();
    elementRectCache = new WeakMap();
    ensureStyles();
    clearFlags();
    const bodyEvidence = visualEvidenceText(document.body, 10000);
    const bodyTextLength = bodyEvidence.length;
    const sparsePage = Boolean(document.body && document.body.children.length <= 24 && bodyTextLength <= 900);
    const pageType = currentPageType(bodyEvidence.slice(0, 2500), sparsePage ? "sparse-page" : "");
    const passiveSurface = isPassiveSurface(pageType);
    const permissionCandidates = collectPermissionTrapCandidates({ pageType, sparsePage });
    const flags = [];
    const popupSignals = [];
    const popupTexts = [];
    flagOpaqueActionLinks(flags, passiveSurface);
    const popupCandidates = collectPopupCandidates({ sparsePage });
    popupCandidates.forEach((el) => {
      const text = visualEvidenceText(el, 1800).slice(0, 1400);
      popupTexts.push(text);
      const score = ClariFiScoring.scoreInteractionRisk({
        type: "popup_action",
        url: location.href,
        localText: text,
        overlayLike: true,
        weakDismissal: !hasClearDismissal(el),
        visualSurface: hasVisualSurface(el),
        pageType,
      });
      score.signals.filter((signal) => signal.level !== "Low").forEach((signal) => {
        popupSignals.push(signal);
        if (!passiveSurface && ClariFiScoring.isCoreRiskSignal(signal)) flagNode(flags, el, signal);
      });
    });
    permissionCandidates.forEach((el) => {
      const text = visualEvidenceText(el, 2000).slice(0, 1600);
      popupTexts.push(text);
      const score = ClariFiScoring.scoreInteractionRisk({
        type: "notification_permission",
        url: location.href,
        localText: text,
        pageType,
        overlayLike: isOverlayLikeElement(el),
        sparsePage,
        actionControl: hasPermissionActionControl(el),
      });
      score.signals.forEach((signal) => {
        popupSignals.push(signal);
        if (!passiveSurface && signal.level !== "Low" && ClariFiScoring.isCoreRiskSignal(signal)) flagNode(flags, el, signal);
      });
    });
    const visualVerificationCandidates = new Set([...popupCandidates, ...permissionCandidates]);
    if (sparsePage && document.body) visualVerificationCandidates.add(document.body);
    visualVerificationCandidates.forEach((el) => {
      const text = visualEvidenceText(el, 2200);
      const score = ClariFiScoring.scoreVisualVerificationTrap({
        url: location.href,
        localText: text,
        pageType,
        overlayLike: isOverlayLikeElement(el),
        sparsePage,
        actionControl: hasPermissionActionControl(el),
        visualSurface: hasVisualSurface(el),
      });
      score.signals.forEach((signal) => {
        popupSignals.push(signal);
        popupTexts.push(text);
        if (!passiveSurface && signal.level !== "Low" && ClariFiScoring.isCoreRiskSignal(signal)) flagNode(flags, el, signal);
      });
    });

    if (passiveSurface && !popupSignals.length) {
      clearPassiveArtifacts();
      const passiveScore = ClariFiScoring.scoreInteractionRisk({
        type: "page_scan",
        url: location.href,
        pageType,
        localText: "",
        domSignals: [],
        externalSignals: [],
        title: document.title,
      });
      const result = {
        url: location.href,
        title: document.title,
        score: passiveScore.score,
        level: passiveScore.level,
        pageType,
        scanStatus: "complete",
        safeReason: "Passive page: ClariFi checks outbound links on hover/click.",
        flags: [],
        textSignals: [],
        urlSignals: [],
        externalSignals: [],
        pageText: "",
        highValueFlow: false,
        combination: "no major combination",
        scamType: "context only / no scam detected",
        interactionMode: "preclick_only",
        interactionRisk: passiveScore.interactionRisk,
        timestamp: Date.now(),
        scanId,
      };
      chrome.runtime.sendMessage({ type: "SCAN_RESULT", data: result });
      debugScan({
        pageType,
        passiveSurface: true,
        scanStatus: "complete",
        flaggedNodes: 0,
        reason: "Passive surface returned early; page text is context only.",
      });
      return;
    }
    const pageText = popupTexts.join(" ").slice(0, 2500);

    const scored = ClariFiScoring.scoreInteractionRisk({
      type: "page_scan",
      url: location.href,
      localText: pageText,
      domSignals: popupSignals,
      externalSignals: [],
      pageType,
      title: document.title,
      dom: popupSignals.length ? "role=dialog" : "",
    });
    const result = {
      url: location.href,
      title: document.title,
      score: scored.score,
      level: scored.level,
      pageType,
      scanStatus: "complete",
      flags: ClariFiScoring.dedupeSignals(popupSignals),
      pageText,
      highValueFlow: false,
      combination: scored.combination,
      scamType: scored.scamType,
      timestamp: Date.now(),
      scanId,
      interactionMode: passiveSurface ? "preclick_only" : "interaction_scoped",
      interactionRisk: scored.interactionRisk,
    };
    const interventionResult = {
      ...result,
      signals: scored.signals,
      recommendation: scored.signals.some((signal) => signal.type === "notification-trap")
        ? "Do not click Allow or enable browser notifications. Real CAPTCHA checks do not need notification permission."
        : "Do not download software or accept a security prompt from this popup. Close the tab and navigate directly to the official site if needed.",
    };
    if (ClariFiScoring.shouldIntervenePage(interventionResult) && !IS_TOP_FRAME) {
      chrome.runtime.sendMessage({
        type: "FRAME_RISK",
        data: {
          ...interventionResult,
          frameUrl: location.href,
          frameSource: true,
        },
      });
      activePageIntervention = null;
      getOwnedElementById("clarifi-danger-frame")?.remove();
      getOwnedElementById("clarifi-page-warning")?.remove();
    } else if (ClariFiScoring.shouldIntervenePage(interventionResult)) {
      activePageIntervention = interventionResult;
      const interventionKey = `${location.href}|${interventionResult.scamType}|${interventionResult.score}`;
      ensureDangerFrame();
      if (!pageInterventionBypassed && promptedInterventionKey !== interventionKey) {
        promptedInterventionKey = interventionKey;
        showDecisionModal(interventionResult, () => {
          pageInterventionBypassed = true;
        }, {
          cancelLabel: "Stay safe",
          proceedLabel: "Continue anyway",
        });
      }
    } else if ((pageType === "permission_trap" || pageType === "predatory_popup" || popupSignals.length) && scored.level === "High") {
      activePageIntervention = null;
      showPageWarning(interventionResult);
      getOwnedElementById("clarifi-danger-frame")?.remove();
    } else {
      activePageIntervention = null;
      pageInterventionBypassed = false;
      promptedInterventionKey = "";
      getOwnedElementById("clarifi-danger-frame")?.remove();
      getOwnedElementById("clarifi-page-warning")?.remove();
    }
    if (IS_TOP_FRAME) chrome.runtime.sendMessage({ type: "SCAN_RESULT", data: result });
    debugScan({
      pageType,
      passiveSurface: false,
      scanStatus: "complete",
      flaggedNodes: popupSignals.length,
    });
  }

  function cancelScheduledScan() {
    clearTimeout(scanTimer);
    scanTimer = null;
    if (scanIdleHandle === null) return;
    if (scanIdleFallbackTimer) clearTimeout(scanIdleHandle);
    else window.cancelIdleCallback?.(scanIdleHandle);
    scanIdleHandle = null;
    scanIdleFallbackTimer = false;
  }

  function runScanWhenIdle() {
    scanIdleHandle = null;
    scanIdleFallbackTimer = false;
    scanPage();
  }

  function scheduleScan(delay = 0) {
    cancelScheduledScan();
    scanTimer = setTimeout(() => {
      scanTimer = null;
      if (typeof window.requestIdleCallback === "function") {
        scanIdleFallbackTimer = false;
        scanIdleHandle = window.requestIdleCallback(runScanWhenIdle, { timeout: 200 });
        return;
      }
      scanIdleFallbackTimer = true;
      scanIdleHandle = setTimeout(runScanWhenIdle, 200);
    }, delay);
  }

  function ensureFloating(id) {
    let node = getOwnedElementById(id);
    if (node) return node;
    node = document.createElement("div");
    node.id = id;
    markClariFiOwned(node);
    document.body.appendChild(node);
    return node;
  }

  function moveFloating(node, event) {
    node.style.left = `${Math.min(event.clientX + 14, window.innerWidth - 360)}px`;
    node.style.top = `${Math.max(event.clientY - 60, 8)}px`;
  }

  function isDownloadLikeAnchor(anchor) {
    const downloadName = anchor.getAttribute?.("download") || "";
    const href = anchor.href || anchor.getAttribute?.("href") || "";
    return anchor.hasAttribute?.("download") ||
      DOWNLOAD_FILE_EXT_PATTERN.test(href) ||
      DOWNLOAD_FILE_EXT_PATTERN.test(downloadName);
  }

  function shouldEvaluateAnchor(anchor) {
    if (!anchor?.href) return false;
    return anchor.href.startsWith("http") || isDownloadLikeAnchor(anchor);
  }

  function localLinkResult(anchor) {
    const text = visibleText(anchor).slice(0, 200);
    const context = localContextFor(anchor);
    if (/\b(?:add to (?:chrome|edge|firefox|opera|browser)|get (?:the )?(?:chrome|edge|firefox|browser )?extension|install (?:the |this )?(?:chrome|edge|firefox|browser )?extension)\b/i.test(text)) {
      return ClariFiScoring.scoreInteractionRisk({
        type: "install_extension",
        url: location.href,
        sourceUrl: location.href,
        destinationUrl: anchor.href,
        visibleText: text,
        localText: context,
        pageType: currentPageType(),
      });
    }
    const downloadLike = isDownloadLikeAnchor(anchor);
    return ClariFiScoring.scoreInteractionRisk({
      type: downloadLike ? "download" : "link_hover",
      url: location.href,
      destinationUrl: anchor.href,
      visibleText: text,
      visibleHost: visibleHostFromText(text),
      sourceUrl: location.href,
      localText: context,
      pageType: currentPageType(),
      externalSignals: [],
    });
  }

  function notificationControlResult(control) {
    if (!control || isClariFiUiElement(control) || isDemoOrExampleElement(control)) return null;
    const controlText = visualEvidenceText(control, 700);
    const localText = [controlText, localContextFor(control)].filter(Boolean).join(" ").slice(0, 2000);
    if (!ClariFiScoring.hasNotificationPermissionTrap(localText, {
      overlayLike: isOverlayLikeElement(control),
      sparsePage: false,
      actionControl: true,
      directControl: true,
      pageType: currentPageType(localText),
    })) return null;
    return ClariFiScoring.scoreInteractionRisk({
      type: "notification_permission",
      url: location.href,
      localText,
      pageType: currentPageType(localText),
      overlayLike: isOverlayLikeElement(control),
      sparsePage: false,
      actionControl: true,
      directControl: true,
    });
  }

  function destinationForActionableControl(control) {
    if (!control) return "";
    const anchor = control.closest?.("a[href]");
    if (anchor?.href) return anchor.href;
    const explicitFormAction = control.form?.getAttribute?.("action");
    if (explicitFormAction) {
      try {
        const resolved = new URL(explicitFormAction, location.href);
        if (["http:", "https:"].includes(resolved.protocol)) return resolved.href;
      } catch (_) {}
    }
    for (const name of ["data-href", "data-url", "data-destination", "data-target-url", "formaction"]) {
      const value = control.getAttribute?.(name);
      if (!value) continue;
      try {
        const resolved = new URL(value, location.href);
        if (["http:", "https:"].includes(resolved.protocol)) return resolved.href;
      } catch (_) {}
    }
    return "";
  }

  function extensionInstallControlResult(control) {
    if (!control || isClariFiUiElement(control) || isDemoOrExampleElement(control)) return null;
    const visibleText = visualEvidenceText(control, 300);
    if (!/\b(?:add to (?:chrome|edge|firefox|opera|browser)|get (?:the )?(?:chrome|edge|firefox|browser )?extension|install (?:the |this )?(?:chrome|edge|firefox|browser )?extension)\b/i.test(visibleText)) return null;
    return ClariFiScoring.scoreInteractionRisk({
      type: "install_extension",
      url: location.href,
      sourceUrl: location.href,
      destinationUrl: destinationForActionableControl(control),
      visibleText,
      localText: localContextFor(control),
      pageType: currentPageType(),
    });
  }

  function appendText(parent, tag, text, className) {
    const node = markClariFiOwned(document.createElement(tag));
    if (className) node.className = className;
    node.textContent = String(text || "");
    parent.appendChild(node);
    return node;
  }

  function warningFor(result) {
    if (globalThis.ClariFiFeatures?.isEnabled("calmIntervention") && globalThis.ClariFiWarnings) {
      return result.warning || ClariFiWarnings.normalize(result);
    }
    const explanation = result.primaryRisk || ClariFiScoring.primaryRiskExplanation(result);
    return {
      state: result.level === "High" ? "stop" : result.level === "Medium" ? "caution" : "quiet",
      headline: explanation.title,
      trigger: explanation.what,
      consequence: explanation.action || result.recommendation || "",
      recommendedAction: { label: "Stay here" },
      details: { score: result.score || 0, level: result.level || "Low", explanation: explanation.action || "" },
    };
  }

  function showPageWarning(result) {
    if (siteSnoozed) return;
    if (muted) return;
    getOwnedElementById("clarifi-shield")?.classList.remove("visible");
    let warning = getOwnedElementById("clarifi-page-warning");
    if (!warning) {
      warning = document.createElement("div");
      warning.id = "clarifi-page-warning";
      markClariFiOwned(warning);
      document.body.appendChild(warning);
    }
    const warningModel = warningFor(result);
    warning.replaceChildren();
    const dismiss = appendText(warning, "button", "x");
    dismiss.type = "button";
    dismiss.setAttribute("aria-label", "Dismiss ClariFi warning");
    appendText(warning, "strong", warningModel.headline);
    appendText(warning, "p", warningModel.trigger);
    appendText(warning, "p", warningModel.consequence);
    dismiss.addEventListener("click", () => warning.remove(), { once: true });
  }

  function ensureDangerFrame() {
    if (getOwnedElementById("clarifi-danger-frame")) return;
    const frame = document.createElement("div");
    frame.id = "clarifi-danger-frame";
    markClariFiOwned(frame);
    frame.setAttribute("aria-hidden", "true");
    document.body.appendChild(frame);
  }

  function showDecisionModal(result, onProceed, options = {}) {
    if (siteSnoozed) return;
    const previouslyFocused = options.restoreFocusElement || document.activeElement;
    if (options.blurActive !== false && document.activeElement?.blur) document.activeElement.blur();
    getOwnedElementById("clarifi-page-warning")?.remove();
    getOwnedElementById("clarifi-link-sticky")?.remove();
    let shield = getOwnedElementById("clarifi-shield");
    if (!shield) {
      shield = document.createElement("div");
      shield.id = "clarifi-shield";
      markClariFiOwned(shield);
      document.body.appendChild(shield);
    }
    const explanation = result.primaryRisk || ClariFiScoring.primaryRiskExplanation(result);
    const warningModel = warningFor(result);
    shield.replaceChildren();
    const modal = markClariFiOwned(document.createElement("div"));
    modal.className = "clarifi-modal";
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-modal", "true");
    modal.setAttribute("aria-label", `ClariFi ${warningModel.state} guidance`);
    appendText(modal, "h2", options.heading || warningModel.headline);
    appendText(modal, "span", "What ClariFi noticed", "clarifi-modal-label");
    appendText(modal, "p", warningModel.trigger);
    appendText(modal, "span", "What could happen", "clarifi-modal-label");
    appendText(modal, "p", warningModel.consequence);
    appendText(modal, "span", "Safest next step", "clarifi-modal-label");
    appendText(modal, "p", warningModel.recommendedAction.label, "clarifi-modal-guidance");
    const details = markClariFiOwned(document.createElement("details"));
    details.className = "clarifi-modal-details";
    appendText(details, "summary", "Show diagnostic details");
    appendText(details, "p", `Score ${warningModel.details.score}/100 · ${warningModel.details.level}. ${warningModel.details.explanation}`.trim());
    modal.appendChild(details);
    const actions = markClariFiOwned(document.createElement("div"));
    actions.className = "clarifi-modal-actions";
    const cancel = appendText(actions, "button", options.cancelLabel || "Stay here", "clarifi-cancel");
    cancel.type = "button";
    const proceed = appendText(actions, "button", options.proceedLabel || "Proceed anyway", "clarifi-proceed");
    proceed.type = "button";
    modal.appendChild(actions);
    const feedback = markClariFiOwned(document.createElement("div"));
    feedback.className = "clarifi-warning-feedback";
    appendText(feedback, "span", "Was this warning accurate?");
    const correct = appendText(feedback, "button", "Correct warning");
    correct.type = "button";
    const incorrect = appendText(feedback, "button", "Incorrect warning");
    incorrect.type = "button";
    modal.appendChild(feedback);
    shield.appendChild(modal);
    shield.classList.add("visible");
    const closeModal = ({ restore = false } = {}) => {
      shield.classList.remove("visible");
      shield.removeEventListener("keydown", trapKeys, true);
      if (restore && previouslyFocused?.isConnected && typeof previouslyFocused.focus === "function") {
        setTimeout(() => previouslyFocused.focus(), 0);
      }
    };
    const trapKeys = (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopImmediatePropagation();
        closeModal();
        options.onCancel?.();
        return;
      }
      if (event.key !== "Tab") return;
      const focusables = [...modal.querySelectorAll("button,[href],input,select,textarea,[tabindex]:not([tabindex='-1'])")]
        .filter((el) => !el.disabled && el.offsetParent !== null);
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    shield.addEventListener("keydown", trapKeys, true);
    cancel.addEventListener("click", () => {
      closeModal();
      options.onCancel?.();
    }, { once: true });
    proceed.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "LOG_OVERRIDE", url: result.url, score: result.score, level: result.level, scamType: result.scamType });
      closeModal({ restore: Boolean(options.restoreFocusOnProceed) });
      onProceed();
    }, { once: true });
    correct.addEventListener("click", () => {
      chrome.runtime.sendMessage({
        type: "SUBMIT_FEEDBACK",
        url: result.url || location.href,
        verdict: "helpful",
        score: result.score,
        level: result.level,
        scamType: result.scamType,
        warningType: explanation.category,
      });
      correct.textContent = "Saved";
    }, { once: true });
    incorrect.addEventListener("click", () => {
      chrome.runtime.sendMessage({
        type: "SUBMIT_FEEDBACK",
        url: result.url || location.href,
        verdict: "false_positive",
        score: result.score,
        level: result.level,
        scamType: result.scamType,
        warningType: explanation.category,
      });
      incorrect.textContent = "Saved";
    }, { once: true });
    setTimeout(() => cancel.focus(), 0);
  }

  function shouldInterceptClick(anchor, result) {
    return ClariFiScoring.shouldInterceptLink(result);
  }

  function shouldRespectNativeClick(event) {
    return ClariFiScoring.shouldPreserveNativeClick({
      button: event.button,
      ctrlKey: event.ctrlKey,
      metaKey: event.metaKey,
      shiftKey: event.shiftKey,
      altKey: event.altKey,
    });
  }

  function navigationIntent(event, anchor) {
    const newContext = event.button === 1 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey ||
      (anchor.target && anchor.target !== "_self");
    return {
      target: anchor.target || "_self",
      newContext,
      newWindow: Boolean(event.shiftKey),
    };
  }

  function navigateAnchor(anchor, intent = {}) {
    if (intent.newContext || (anchor.target && anchor.target !== "_self")) {
      const target = intent.newWindow ? "_blank" : (intent.target || "_blank");
      window.open(anchor.href, target, "noopener");
      return;
    }
    location.assign(anchor.href);
  }

  function interceptAnchorNavigation(event) {
    const anchor = event.target?.closest?.("a[href]");
    if (!shouldEvaluateAnchor(anchor)) return false;
    if (shouldRespectNativeClick(event)) return false;
    if (approvedLinks.has(anchor)) {
      approvedLinks.delete(anchor);
      return false;
    }
    const result = localLinkResult(anchor);
    if (!shouldInterceptClick(anchor, result)) return false;
    event.preventDefault();
    event.stopImmediatePropagation();
    const intent = navigationIntent(event, anchor);
    showDecisionModal(result, () => navigateAnchor(anchor, intent));
    return true;
  }

  function sensitiveFieldTypesFor(formOrInput) {
    const fields = formOrInput?.matches?.("form")
      ? [...formOrInput.querySelectorAll("input,textarea,select")]
      : [formOrInput].filter(Boolean);
    return fields
      .map((field) => `${field.type || ""} ${fieldLabel(field)}`)
      .filter((label) => SENSITIVE_FORM_FIELDS.some((rx) => rx.test(label)))
      .sort();
  }

  function hashText(value) {
    let hash = 0;
    const text = String(value || "");
    for (let i = 0; i < text.length; i += 1) hash = ((hash << 5) - hash + text.charCodeAt(i)) | 0;
    return String(hash >>> 0);
  }

  function approvalFingerprint(target, result, contextText = "") {
    const form = target?.matches?.("form") ? target : target?.form || null;
    return [
      location.href,
      form?.action || "",
      sensitiveFieldTypesFor(form || target).join("|"),
      hashText(`${contextText || ""}|${(result?.signals || []).map((signal) => `${signal.type}:${signal.level}:${signal.label}`).join("|")}`),
    ].join("||");
  }

  function approveOnce(store, target, fingerprint) {
    store.set(target, { fingerprint, expiresAt: Date.now() + APPROVAL_TTL_MS });
  }

  function consumeApproval(store, target, fingerprint) {
    const approval = store.get(target);
    if (!approval) return false;
    store.delete(target);
    return approval.fingerprint === fingerprint && approval.expiresAt >= Date.now();
  }

  function hasValidApproval(store, target, fingerprint) {
    const approval = store.get(target);
    if (!approval) return false;
    if (approval.fingerprint === fingerprint && approval.expiresAt >= Date.now()) return true;
    store.delete(target);
    return false;
  }

  function sensitiveInputResult(input) {
    if (!input || muted) return null;
    const label = fieldLabel(input);
    const sensitive = input.type === "password" || SENSITIVE_FORM_FIELDS.some((rx) => rx.test(label));
    if (!sensitive) return null;
    const pageType = currentPageType();
    const formText = localContextFor(input);
    const result = ClariFiScoring.scoreInteractionRisk({
      type: "sensitive_input",
      url: location.href,
      currentUrl: location.href,
      formActionUrl: input.form?.action || "",
      localText: formText,
      fieldTypes: [label, input.type],
      pageType,
    });
    if (result.level !== "High") return null;
    result.url = location.href;
    result.scamType = result.scamType || "credential or payment shield";
    return { result, formText, fingerprint: approvalFingerprint(input, result, formText) };
  }

  function blockSensitiveInputIntent(event) {
    if (siteSnoozed) return;
    const input = event.target?.closest?.("input, textarea");
    const scored = sensitiveInputResult(input);
    if (!input || !scored) return;
    if (hasValidApproval(approvedInputs, input, scored.fingerprint)) {
      return;
    }
    event.preventDefault?.();
    event.stopImmediatePropagation?.();
    input.blur();
    showDecisionModal(scored.result, () => {
      approveOnce(approvedInputs, input, scored.fingerprint);
      input.focus();
    }, {
      restoreFocusElement: input,
      restoreFocusOnProceed: true,
    });
  }

  function endInputApproval(input) {
    if (input) approvedInputs.delete(input);
  }

  function endFormApprovals(form) {
    if (!form) return;
    approvedForms.delete(form);
    const fields = form.querySelectorAll?.("input,textarea,select") || [];
    for (let index = 0; index < fields.length; index += 1) endInputApproval(fields[index]);
  }

  function invalidateApprovalsForNode(node) {
    const element = node?.nodeType === TEXT_NODE ? node.parentElement : node;
    if (!element || isClariFiUiElement(element)) return;
    const input = element.matches?.("input,textarea,select") ? element : element.closest?.("input,textarea,select");
    if (input) endInputApproval(input);
    const form = element.matches?.("form") ? element : element.closest?.("form");
    if (form) endFormApprovals(form);
  }

  if (!window.__clarifiInjected) {
    window.__clarifiInjected = true;
    ensureStyles();
    refreshPreferences();
    const tooltip = ensureFloating("clarifi-tooltip");

    document.addEventListener("mouseover", (event) => {
      if (siteSnoozed) return;
      const flagged = closestOwnedFlag(event.target);
      if (flagged && !flagged.classList.contains("clarifi-muted")) {
        tooltip.replaceChildren();
        appendText(tooltip, "strong", `${flagged.dataset.clarifiRisk} - ${flagged.dataset.clarifiFlag}`);
        appendText(tooltip, "span", flagged.dataset.clarifiReason);
        tooltip.classList.add("visible");
        return;
      }
      const control = event.target?.closest?.("button,[role='button'],input[type='button'],input[type='submit'],a[href]");
      const installResult = extensionInstallControlResult(control);
      const installSignal = installResult?.signals?.find((signal) => signal.type === "unverified-extension-install");
      if (installSignal && ClariFiScoring.shouldShowRiskIndicator(installResult)) flagNode([], control, installSignal);
    }, true);

    document.addEventListener("mousemove", (event) => {
      moveFloating(tooltip, event);
    }, true);

    document.addEventListener("mouseout", (event) => {
      if (!closestOwnedFlag(event.target)) tooltip.classList.remove("visible");
    }, true);

    document.addEventListener("pointerdown", blockSensitiveInputIntent, true);
    document.addEventListener("keydown", (event) => {
      if (event.key === "Tab" || event.key === "Enter" || event.key.length === 1) blockSensitiveInputIntent(event);
    }, true);
    document.addEventListener("beforeinput", blockSensitiveInputIntent, true);
    document.addEventListener("blur", (event) => {
      const input = event.target?.closest?.("input, textarea");
      if (input) endInputApproval(input);
    }, true);

    document.addEventListener("click", (event) => {
      if (siteSnoozed) return;
      if (
        activePageIntervention &&
        !pageInterventionBypassed &&
        !isClariFiUiElement(event.target)
      ) {
        event.preventDefault();
        event.stopImmediatePropagation();
        showDecisionModal(activePageIntervention, () => {
          pageInterventionBypassed = true;
        }, {
          cancelLabel: "Stay safe",
          proceedLabel: "Continue anyway",
        });
        return;
      }
      if (interceptAnchorNavigation(event)) return;
      const anchor = event.target.closest("a[href]");
      if (shouldEvaluateAnchor(anchor)) return;

      const control = event.target.closest("button,[role='button'],input[type='button'],input[type='submit']");
      if (!control || approvedControls.has(control)) {
        if (control) approvedControls.delete(control);
        return;
      }
      const result = extensionInstallControlResult(control) || notificationControlResult(control);
      const warnInstall = result?.signals?.some((signal) => signal.type === "unverified-extension-install") && ClariFiScoring.shouldShowUserWarning(result);
      if (result && (warnInstall || ClariFiScoring.shouldShowBlockingModal(result))) {
        event.preventDefault();
        event.stopImmediatePropagation();
        result.url = location.href;
        showDecisionModal(result, () => {
          approvedControls.add(control);
          control.click();
        });
        return;
      }
    }, true);

    document.addEventListener("auxclick", (event) => {
      if (siteSnoozed || event.button !== 1) return;
      interceptAnchorNavigation(event);
    }, true);

    document.addEventListener("focusin", (event) => {
      if (siteSnoozed) return;
      const control = event.target.closest?.("button,[role='button'],input[type='button'],input[type='submit'],a[href]");
      const installResult = extensionInstallControlResult(control);
      const installSignal = installResult?.signals?.find((signal) => signal.type === "unverified-extension-install");
      if (installSignal && ClariFiScoring.shouldShowRiskIndicator(installResult)) flagNode([], control, installSignal);
      const input = event.target.closest("input, textarea");
      const scored = sensitiveInputResult(input);
      if (!input || !scored) return;
      if (hasValidApproval(approvedInputs, input, scored.fingerprint)) return;
      input.blur();
      showDecisionModal(scored.result, () => {
        approveOnce(approvedInputs, input, scored.fingerprint);
        input.focus();
      }, {
        restoreFocusElement: input,
        restoreFocusOnProceed: true,
      });
    }, true);

    document.addEventListener("submit", (event) => {
      if (siteSnoozed) return;
      const form = event.target.closest("form");
      if (!form || muted) return;
      const fields = [...form.querySelectorAll("input,textarea,select")];
      const fieldTypes = fields.map((field) => `${field.type || ""} ${fieldLabel(field)}`);
      if (!fieldTypes.some((field) => SENSITIVE_FORM_FIELDS.some((rx) => rx.test(field)))) return;
      const formText = visibleText(form).slice(0, 1600);
      const result = ClariFiScoring.scoreInteractionRisk({
        type: "form_submit",
        url: location.href,
        currentUrl: location.href,
        formActionUrl: form.action || "",
        localText: formText,
        fieldTypes,
        pageType: currentPageType(),
      });
      const fingerprint = approvalFingerprint(form, result, formText);
      if (consumeApproval(approvedForms, form, fingerprint)) {
        const fields = form.querySelectorAll("input,textarea,select");
        for (let index = 0; index < fields.length; index += 1) endInputApproval(fields[index]);
        return;
      }
      if (result.level !== "High") return;
      event.preventDefault();
      event.stopImmediatePropagation();
      result.url = location.href;
      showDecisionModal(result, () => {
        approveOnce(approvedForms, form, fingerprint);
        if (typeof form.requestSubmit === "function") form.requestSubmit(event.submitter || undefined);
        else form.submit();
      });
    }, true);

    chrome.runtime.onMessage.addListener((msg) => {
      if (msg.type === "RUN_SCAN") scheduleScan();
      if (msg.type === "SHOW_FRAME_RISK" && IS_TOP_FRAME && ClariFiScoring.shouldIntervenePage(msg.data)) {
        if (siteSnoozed) return;
        const frameUrl = msg.data.frameUrl || msg.data.url || "";
        const lastSeenAt = frameRiskBuffer.get(frameUrl) || 0;
        if (Date.now() - lastSeenAt < 500) return;
        frameRiskBuffer.set(frameUrl, Date.now());
        const frameResult = {
          ...msg.data,
          url: msg.data.frameUrl || msg.data.url || location.href,
          sourceUrl: location.href,
          frameSource: true,
        };
        activePageIntervention = frameResult;
        const interventionKey = `${frameResult.frameUrl}|${frameResult.scamType}|${frameResult.score}`;
        ensureDangerFrame();
        if (!pageInterventionBypassed && promptedInterventionKey !== interventionKey) {
          promptedInterventionKey = interventionKey;
          showDecisionModal(frameResult, () => {
            pageInterventionBypassed = true;
          }, {
            cancelLabel: "Stay safe",
            proceedLabel: "Continue anyway",
          });
        }
      }
      if (msg.type === "MUTE_SITE") {
        muted = true;
        document.querySelectorAll(`[${CLARIFI_OWNER_TOKEN_ATTR}="${CSS.escape(CLARIFI_UI_TOKEN)}"][${CLARIFI_FLAG_ATTR}]`).forEach((el) => el.classList.add("clarifi-muted"));
      }
      if (msg.type === "UNMUTE_SITE") {
        muted = false;
        document.querySelectorAll(`[${CLARIFI_OWNER_TOKEN_ATTR}="${CSS.escape(CLARIFI_UI_TOKEN)}"][${CLARIFI_FLAG_ATTR}]`).forEach((el) => el.classList.remove("clarifi-muted"));
      }
    });

    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName === "session" && changes[snoozeKeyForHost()]) {
        refreshSessionSnooze(() => {
          if (!siteSnoozed) scheduleScan();
        });
        return;
      }
      if (areaName !== "sync") return;
      if (changes[PREFERENCE_KEYS.quietMode] || changes[PREFERENCE_KEYS.suppressedSites]) {
        refreshPreferences();
      }
    });

    scanPage();
    setTimeout(scanPage, 2000);
    setTimeout(scanPage, 7000);
    const observer = new MutationObserver((records) => {
      const popupSelector = "[role='dialog'],dialog,.modal,.popup,.overlay,.interstitial,[aria-modal='true'],[class*='modal'],[class*='popup'],[class*='overlay']";
      const nodes = [];
      records.forEach((record) => {
        const target = record.target?.nodeType === TEXT_NODE ? record.target.parentElement : record.target;
        if (!target || isClariFiUiElement(target)) return;
        if (record.type === "attributes") {
          nodes.push(record.target);
          if (["action", "type", "name", "id"].includes(record.attributeName || "")) invalidateApprovalsForNode(target);
        } else if (record.type === "characterData") {
          nodes.push(record.target.parentElement);
        } else {
          nodes.push(record.target);
          for (const node of record.addedNodes) nodes.push(node);
          for (const node of record.removedNodes) {
            if (node.nodeType === ELEMENT_NODE) invalidateApprovalsForNode(node);
          }
        }
      });
      const relevantChange = nodes.some((node) => {
        if (!node) return false;
        if (node.nodeType === ELEMENT_NODE && (isClariFiUiElement(node) || isDemoOrExampleElement(node))) return false;
        if (node.nodeType !== ELEMENT_NODE) return false;
        const candidate = node.closest?.(popupSelector) || node;
        if (candidate.matches?.(popupSelector) || candidate.querySelector?.(popupSelector)) return true;
        const changedText = visualEvidenceText(candidate, 2400);
        const visualVerification = ClariFiScoring.scoreVisualVerificationTrap({
          url: location.href,
          localText: changedText,
          pageType: currentPageType(changedText),
          overlayLike: isOverlayLikeElement(candidate),
          sparsePage: false,
          actionControl: hasPermissionActionControl(candidate),
          visualSurface: hasVisualSurface(candidate),
        });
        return ClariFiScoring.hasNotificationPermissionTrap(changedText) ||
          hasScarewareActionPattern(changedText) ||
          visualVerification.level === "High";
      });
      if (!relevantChange) return;
      scheduleScan(600);
    });
    observer.observe(document.documentElement, {
      childList: true,
      characterData: true,
      attributes: true,
      attributeFilter: ["class", "style", "hidden", "aria-modal", "role", "href", "action", "type", "name", "id"],
      subtree: true,
    });
    setInterval(() => {
      if (location.href !== lastUrl) {
        lastUrl = location.href;
        approvedInputs = new WeakMap();
        approvedForms = new WeakMap();
        snoozeStateLoaded = false;
        chrome.runtime.sendMessage({ type: "SCAN_INVALIDATED" });
        clearPassiveArtifacts();
        scheduleScan(250);
      }
    }, 1000);
  }

  try {
    if (chrome.runtime.getManifest().update_url === undefined) {
      window.__clarifiRunScan = scanPage;
    }
  } catch (_) {}
})();
