// ClariFi content.js - pre-click and high-risk action protection.

(function () {
  const IS_TOP_FRAME = window === window.top;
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

  let lastHoverUrl = "";
  let lastHoverResult = null;
  let muted = false;
  let scanTimer = null;
  let scanIdleHandle = null;
  let scanIdleFallbackTimer = false;
  let hoverTimer = null;
  let scanGeneration = 0;
  let lastUrl = location.href;
  let computedStyleCache = new WeakMap();
  let elementRectCache = new WeakMap();
  const approvedInputs = new WeakSet();
  const approvedForms = new WeakSet();
  const approvedLinks = new WeakSet();
  const pendingLinks = new WeakSet();
  const frameRiskBuffer = new Map();
  let activePageIntervention = null;
  let pageInterventionBypassed = false;
  let promptedInterventionKey = "";
  let quietMode = true;
  let lowRiskSuppressedOnSite = false;
  const PREFERENCE_KEYS = {
    quietMode: "clarifiQuietMode",
    suppressedSites: "clarifiLowRiskSuppressedSites",
  };
  const SESSION_SNOOZE_PREFIX = "snooze:";
  let siteSnoozed = false;
  let snoozeStateLoaded = false;
  let snoozeStateHost = "";

  function ensureStyles() {
    if (document.getElementById("clarifi-styles")) return;
    const style = document.createElement("style");
    style.id = "clarifi-styles";
    style.textContent = `
      .clarifi-flagged {
        outline: 2px solid transparent;
        outline-offset: 3px;
        position: relative;
        cursor: pointer;
        transition: outline-color .2s, background-color .2s;
      }
      .clarifi-risk-high {
        outline-color: #d93025 !important;
        background-color: rgba(217,48,37,.06) !important;
      }
      .clarifi-risk-medium {
        outline-color: #e37400 !important;
        background-color: rgba(227,116,0,.05) !important;
      }
      .clarifi-risk-low {
        outline-color: #188038 !important;
        background-color: rgba(24,128,56,.04) !important;
      }
      .clarifi-flagged::after {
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
      .clarifi-risk-high::after { background:#d93025; }
      .clarifi-risk-medium::after { background:#e37400; content:"Caution"; }
      .clarifi-risk-low::after { background:#188038; content:"Note"; }
      .clarifi-muted { outline-color: transparent !important; background: transparent !important; }
      .clarifi-muted::after { display:none; }
      #clarifi-tooltip, #clarifi-link-preview {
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
      #clarifi-tooltip.visible, #clarifi-link-preview.visible { opacity: 1; transform: translateY(0); }
      #clarifi-link-preview.clarifi-preview-medium {
        border: 1px solid rgba(255,167,38,.42);
      }
      #clarifi-link-preview.clarifi-preview-high {
        border: 2px solid rgba(239,83,80,.78);
        box-shadow: 0 10px 38px rgba(217,48,37,.3);
      }
      #clarifi-tooltip strong, #clarifi-link-preview strong {
        display:block;
        margin-bottom:4px;
        color:#4fc3f7;
        font-size:12px;
        text-transform:uppercase;
        letter-spacing:0;
      }
      #clarifi-link-preview .clarifi-preview-url {
        color: #9ea3b8;
        display: block;
        max-width: 312px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
        margin-top: 4px;
      }
      #clarifi-link-sticky {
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
      #clarifi-link-sticky strong {
        display:block;
        margin: 0 26px 5px 0;
        color:#ffa726;
        font-size:12px;
        text-transform:uppercase;
      }
      #clarifi-link-sticky p { margin:0; color:#cbd1df; }
      #clarifi-link-sticky.clarifi-sticky-high {
        border: 2px solid rgba(239,83,80,.78);
        box-shadow: 0 18px 60px rgba(217,48,37,.3);
      }
      #clarifi-link-sticky.clarifi-sticky-high strong { color:#ff8f8b; }
      #clarifi-link-sticky button {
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
      #clarifi-shield {
        position: fixed;
        inset: 0;
        z-index: 2147483647;
        display: none;
        align-items: center;
        justify-content: center;
        background: rgba(10, 11, 18, .72);
        font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      }
      #clarifi-shield.visible { display: flex; }
      .clarifi-modal {
        width: min(420px, calc(100vw - 28px));
        border: 1px solid rgba(255,255,255,.12);
        border-radius: 12px;
        background: #151622;
        color: #e8eaf0;
        box-shadow: 0 22px 80px rgba(0,0,0,.38);
        padding: 18px;
      }
      .clarifi-modal h2 {
        margin: 0 0 8px;
        font-size: 18px;
        line-height: 1.2;
      }
      .clarifi-modal p { margin: 0 0 12px; color: #aab1c4; }
      .clarifi-modal .clarifi-modal-guidance { color: #e8eaf0; font-weight: 650; }
      .clarifi-modal ul { margin: 0 0 14px 18px; padding: 0; color: #cbd1df; }
      .clarifi-modal li { margin: 4px 0; }
      .clarifi-modal-actions { display: flex; gap: 8px; justify-content: flex-end; }
      .clarifi-modal button {
        border-radius: 8px;
        border: 1px solid rgba(255,255,255,.12);
        padding: 8px 10px;
        font-weight: 800;
        cursor: pointer;
      }
      .clarifi-cancel { background: #25273b; color: #e8eaf0; }
      .clarifi-proceed { background: rgba(217,48,37,.14); color: #ff8f8b; }
      .clarifi-warning-feedback {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 7px;
        margin-top: 13px;
        padding-top: 12px;
        border-top: 1px solid rgba(255,255,255,.09);
      }
      .clarifi-warning-feedback span {
        grid-column: 1 / -1;
        color: #9ea3b8;
        font-size: 11px;
      }
      .clarifi-warning-feedback button {
        padding: 6px 8px;
        background: #22243a;
        color: #cbd1df;
        font-size: 11px;
      }
      #clarifi-page-warning {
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
      #clarifi-page-warning strong {
        display: block;
        margin: 0 26px 6px 0;
        color: #ff8f8b;
        font-size: 13px;
        text-transform: uppercase;
      }
      #clarifi-page-warning p { margin: 0 0 8px; color: #cbd1df; }
      #clarifi-page-warning ul { margin: 0; padding: 0 0 0 18px; color: #aab1c4; }
      #clarifi-page-warning button {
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
      #clarifi-danger-frame {
        position: fixed;
        inset: 0;
        z-index: 2147483645;
        border: 5px solid rgba(217,48,37,.9);
        box-shadow: inset 0 0 32px rgba(217,48,37,.28);
        pointer-events: none;
      }
    `;
    document.head.appendChild(style);
  }

  function clearFlags() {
    document.querySelectorAll(".clarifi-flagged").forEach((node) => {
      node.classList.remove("clarifi-flagged", "clarifi-risk-high", "clarifi-risk-medium", "clarifi-risk-low", "clarifi-muted");
      delete node.dataset.clarifiFlag;
      delete node.dataset.clarifiRisk;
      delete node.dataset.clarifiReason;
    });
    document.querySelectorAll(".clarifi-risk-high,.clarifi-risk-medium,.clarifi-risk-low,.clarifi-muted").forEach((node) => {
      node.classList.remove("clarifi-risk-high", "clarifi-risk-medium", "clarifi-risk-low", "clarifi-muted");
      delete node.dataset.clarifiFlag;
      delete node.dataset.clarifiRisk;
      delete node.dataset.clarifiReason;
    });
  }

  function clearPassiveArtifacts() {
    clearFlags();
    document.getElementById("clarifi-tooltip")?.classList.remove("visible");
    document.getElementById("clarifi-link-preview")?.classList.remove("visible");
    document.getElementById("clarifi-shield")?.classList.remove("visible");
    document.getElementById("clarifi-page-warning")?.remove();
    document.getElementById("clarifi-link-sticky")?.remove();
    document.getElementById("clarifi-danger-frame")?.remove();
    activePageIntervention = null;
    pageInterventionBypassed = false;
    promptedInterventionKey = "";
    frameRiskBuffer.clear();
  }

  function visibleText(node) {
    return (node?.textContent || node?.value || "").trim().replace(/\s+/g, " ");
  }

  function isClariFiUiElement(node) {
    return Boolean(node?.closest?.(
      "#clarifi-shield,#clarifi-page-warning,#clarifi-link-sticky,#clarifi-tooltip,#clarifi-link-preview,#clarifi-danger-frame,[class^='clarifi-'],[class*=' clarifi-']"
    ));
  }

  function isDemoOrExampleElement(node) {
    return Boolean(node?.closest?.("[data-clarifi-demo='true'],[data-clarifi-example='true']"));
  }

  function evidenceText(node, maxLength = 1600) {
    if (!node || isClariFiUiElement(node) || isDemoOrExampleElement(node)) return "";
    if (!node.querySelector?.("[data-clarifi-demo='true'],[data-clarifi-example='true'],#clarifi-shield,#clarifi-page-warning,#clarifi-link-sticky,#clarifi-tooltip,#clarifi-link-preview,#clarifi-danger-frame")) {
      return visibleText(node).slice(0, maxLength);
    }
    const clone = node.cloneNode(true);
    clone.querySelectorAll(
      "[data-clarifi-demo='true'],[data-clarifi-example='true'],#clarifi-shield,#clarifi-page-warning,#clarifi-link-sticky,#clarifi-tooltip,#clarifi-link-preview,#clarifi-danger-frame"
    ).forEach((element) => element.remove());
    return visibleText(clone).slice(0, maxLength);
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
      ? [...node.querySelectorAll("img,svg,canvas,video,source,[aria-label],[title],[role='img'],button,[role='button'],input")]
      : [];
    const elements = [node, ...descendants];
    elements.slice(0, 80).forEach((el) => {
      if (isClariFiUiElement(el) || isDemoOrExampleElement(el)) return;
      [
        "alt",
        "aria-label",
        "title",
        "placeholder",
        "value",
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
    });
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
        document.querySelectorAll(".clarifi-risk-low").forEach((node) => {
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
        clearTimeout(hoverTimer);
        document.getElementById("clarifi-link-preview")?.classList.remove("visible");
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
      el.closest("label")?.textContent,
      el.id ? document.querySelector(`label[for="${CSS.escape(el.id)}"]`)?.textContent : "",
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
    if (!node || node.dataset.clarifiFlag) return;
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
    node.classList.add("clarifi-flagged", `clarifi-risk-${signal.level.toLowerCase()}`);
    if (muted) node.classList.add("clarifi-muted");
  }

  function isOverlayLikeElement(el) {
    if (!el || el.id?.startsWith("clarifi") || isClariFiUiElement(el) || isDemoOrExampleElement(el)) return false;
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
    const forcedAction = /run (?:a )?(?:quick|security|virus|malware) scan|scan now|download|install|update now|remove|clean|call (?:now|support)|enable notifications?|click allow/i.test(normalized);
    return securityClaim && forcedAction;
  }

  function collectPopupCandidates({ sparsePage = false } = {}) {
    const candidates = new Set();
    document.querySelectorAll("[role='dialog'],dialog,.modal,.popup,.overlay,.interstitial,[aria-modal='true'],[class*='modal'],[class*='popup'],[class*='overlay']").forEach((el) => {
      if (!isClariFiUiElement(el) && !isDemoOrExampleElement(el)) candidates.add(el);
    });
    [...(document.body?.children || [])].forEach((el) => {
      if (isOverlayLikeElement(el)) candidates.add(el);
    });
    if (sparsePage && document.body) {
      const bodyText = visualEvidenceText(document.body, 2200);
      if (hasScarewareActionPattern(bodyText)) candidates.add(document.body);
    }
    return [...candidates].filter((el) => {
      const text = visualEvidenceText(el, 2200);
      const sparseScareware = sparsePage && el === document.body && hasScarewareActionPattern(text);
      return text.length >= 12 && (isOverlayLikeElement(el) || sparseScareware || hasVisualSurface(el)) && /allow|robot|captcha|human verification|suspicious traffic|ddos[-\s]?guard|notification|vpn|download|install|update now|out of date|outdated|known vulnerabilities?|virus|viruses|malware|infected|support|remote access|call now|gift card|wire transfer|crypto|browser locked|security warning|safety warning|quick scan/i.test(text);
    }).slice(0, 8);
  }

  function hasPermissionActionControl(el) {
    const container = closestMeaningfulContainer(el);
    return [...container.querySelectorAll("button,[role='button'],a[href]")].some((control) =>
      /\b(?:allow|enable notifications?|continue|verify|start|watch|unlock|open|scan|check)\b/i.test(visualEvidenceText(control, 500))
    );
  }

  function collectPermissionTrapCandidates({ pageType, sparsePage }) {
    const candidates = new Set();
    document.querySelectorAll("h1,h2,h3,p,main,[role='main'],section,[role='dialog'],dialog").forEach((el) => {
      if (isClariFiUiElement(el) || isDemoOrExampleElement(el)) return;
      const text = visualEvidenceText(el, 1800);
      const overlayLike = isOverlayLikeElement(el);
      const actionControl = hasPermissionActionControl(el);
      if (text && ClariFiScoring.shouldEvaluatePermissionTrap({
        localText: text,
        pageType,
        overlayLike,
        sparsePage,
        actionControl,
      })) candidates.add(el);
    });
    if (document.body && !isPassiveSurface(pageType)) {
      const bodyText = visualEvidenceText(document.body, 4000);
      if (ClariFiScoring.hasNotificationPermissionTrap(bodyText, { sparsePage })) candidates.add(document.body);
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
    [...document.querySelectorAll("a[href]")]
      .filter((anchor) => anchor.href?.startsWith("http") && /\b(?:watch|play|stream)\b/i.test(visibleText(anchor)))
      .slice(0, 60)
      .forEach((anchor) => {
        const result = localLinkResult(anchor);
        const signal = result.signals?.find((item) => item.type === "opaque-destination");
        if (signal) flagNode(flags, anchor, signal);
      });
  }

  function scanPage() {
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
      document.getElementById("clarifi-danger-frame")?.remove();
      document.getElementById("clarifi-page-warning")?.remove();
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
      document.getElementById("clarifi-danger-frame")?.remove();
    } else {
      activePageIntervention = null;
      pageInterventionBypassed = false;
      promptedInterventionKey = "";
      document.getElementById("clarifi-danger-frame")?.remove();
      document.getElementById("clarifi-page-warning")?.remove();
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
    let node = document.getElementById(id);
    if (node) return node;
    node = document.createElement("div");
    node.id = id;
    document.body.appendChild(node);
    return node;
  }

  function moveFloating(node, event) {
    node.style.left = `${Math.min(event.clientX + 14, window.innerWidth - 360)}px`;
    node.style.top = `${Math.max(event.clientY - 60, 8)}px`;
  }

  function checkLink(url, anchor, lookupMode = "local") {
    const text = visibleText(anchor).slice(0, 200);
    const localContext = localContextFor(anchor);
    return new Promise((resolve) => {
      chrome.runtime.sendMessage({
        type: "PRECLICK_CHECK",
        url,
        context: {
          text,
          localContext,
          visibleHost: visibleHostFromText(text),
          sourceUrl: location.href,
          pageType: currentPageType(),
          interactionType: lookupMode === "click" ? "link_click" : "link_hover",
          lookupMode,
        },
      }, (response) => {
        if (chrome.runtime.lastError) {
          resolve(null);
          return;
        }
        resolve(response?.result || null);
      });
    });
  }

  function localLinkResult(anchor) {
    const text = visibleText(anchor).slice(0, 200);
    const downloadLike = anchor.hasAttribute("download") || /\.(?:exe|msi|dmg|pkg|apk|crx|zip)(?:$|[?#])/i.test(anchor.href);
    return ClariFiScoring.scoreInteractionRisk({
      type: downloadLike ? "download" : "link_hover",
      url: location.href,
      destinationUrl: anchor.href,
      visibleText: text,
      visibleHost: visibleHostFromText(text),
      sourceUrl: location.href,
      localText: localContextFor(anchor),
      pageType: currentPageType(),
      externalSignals: [],
    });
  }

  function appendText(parent, tag, text, className) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.textContent = String(text || "");
    parent.appendChild(node);
    return node;
  }

  function renderLinkPreview(result, url) {
    if (siteSnoozed) return;
    const preview = ensureFloating("clarifi-link-preview");
    preview.replaceChildren();
    if (!ClariFiScoring.shouldShowRiskIndicator(result)) {
      preview.classList.remove("visible");
      return;
    }
    preview.classList.toggle("clarifi-preview-high", result.level === "High");
    preview.classList.toggle("clarifi-preview-medium", result.level === "Medium");
    const explanation = result.primaryRisk || ClariFiScoring.primaryRiskExplanation(result);
    appendText(preview, "strong", result.level === "High" ? explanation.title : `Caution: ${explanation.title}`);
    appendText(preview, "span", explanation.what || result.recommendation);
    appendText(preview, "span", url, "clarifi-preview-url");
  }

  function showStickyLinkWarning(result, url) {
    if (siteSnoozed) return;
    if (!result || result.score < 25 || muted) return;
    let node = document.getElementById("clarifi-link-sticky");
    if (!node) {
      node = document.createElement("div");
      node.id = "clarifi-link-sticky";
      document.body.appendChild(node);
    }
    node.classList.toggle("clarifi-sticky-high", result.level === "High");
    const explanation = result.primaryRisk || ClariFiScoring.primaryRiskExplanation(result);
    node.replaceChildren();
    const dismiss = appendText(node, "button", "x");
    dismiss.type = "button";
    dismiss.setAttribute("aria-label", "Dismiss ClariFi link warning");
    appendText(node, "strong", result.level === "High" ? explanation.title : `Caution: ${explanation.title}`);
    appendText(node, "p", `${explanation.what} ${result.level === "Medium" ? "Verify the domain before continuing." : explanation.action}`.trim());
    appendText(node, "span", url, "clarifi-preview-url");
    dismiss.addEventListener("click", () => node.remove(), { once: true });
  }

  function showPageWarning(result) {
    if (siteSnoozed) return;
    if (muted) return;
    document.getElementById("clarifi-shield")?.classList.remove("visible");
    let warning = document.getElementById("clarifi-page-warning");
    if (!warning) {
      warning = document.createElement("div");
      warning.id = "clarifi-page-warning";
      document.body.appendChild(warning);
    }
    const explanation = result.primaryRisk || ClariFiScoring.primaryRiskExplanation(result);
    warning.replaceChildren();
    const dismiss = appendText(warning, "button", "x");
    dismiss.type = "button";
    dismiss.setAttribute("aria-label", "Dismiss ClariFi warning");
    appendText(warning, "strong", explanation.title);
    appendText(warning, "p", `${explanation.what} ${explanation.action}`.trim());
    dismiss.addEventListener("click", () => warning.remove(), { once: true });
  }

  function ensureDangerFrame() {
    if (document.getElementById("clarifi-danger-frame")) return;
    const frame = document.createElement("div");
    frame.id = "clarifi-danger-frame";
    frame.setAttribute("aria-hidden", "true");
    document.body.appendChild(frame);
  }

  function showDecisionModal(result, onProceed, options = {}) {
    if (siteSnoozed) return;
    document.getElementById("clarifi-page-warning")?.remove();
    document.getElementById("clarifi-link-sticky")?.remove();
    document.getElementById("clarifi-link-preview")?.classList.remove("visible");
    let shield = document.getElementById("clarifi-shield");
    if (!shield) {
      shield = document.createElement("div");
      shield.id = "clarifi-shield";
      document.body.appendChild(shield);
    }
    const explanation = result.primaryRisk || ClariFiScoring.primaryRiskExplanation(result);
    shield.replaceChildren();
    const modal = document.createElement("div");
    modal.className = "clarifi-modal";
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-modal", "true");
    modal.setAttribute("aria-label", "ClariFi risk warning");
    appendText(modal, "h2", options.heading || explanation.title);
    appendText(modal, "p", explanation.what);
    appendText(modal, "p", explanation.action || result.recommendation, "clarifi-modal-guidance");
    const actions = document.createElement("div");
    actions.className = "clarifi-modal-actions";
    const cancel = appendText(actions, "button", options.cancelLabel || "Stay here", "clarifi-cancel");
    cancel.type = "button";
    const proceed = appendText(actions, "button", options.proceedLabel || "Proceed anyway", "clarifi-proceed");
    proceed.type = "button";
    modal.appendChild(actions);
    const feedback = document.createElement("div");
    feedback.className = "clarifi-warning-feedback";
    appendText(feedback, "span", "Was this warning accurate?");
    const correct = appendText(feedback, "button", "Correct warning");
    correct.type = "button";
    const incorrect = appendText(feedback, "button", "Incorrect warning");
    incorrect.type = "button";
    modal.appendChild(feedback);
    shield.appendChild(modal);
    shield.classList.add("visible");
    cancel.addEventListener("click", () => {
      shield.classList.remove("visible");
      options.onCancel?.();
    }, { once: true });
    proceed.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "LOG_OVERRIDE", url: result.url, score: result.score, level: result.level, scamType: result.scamType });
      shield.classList.remove("visible");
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
  }

  function shouldInterceptClick(anchor, result) {
    return ClariFiScoring.shouldInterceptLink(result);
  }

  function shouldRespectNativeClick(event, anchor) {
    return ClariFiScoring.shouldPreserveNativeClick({
      button: event.button,
      ctrlKey: event.ctrlKey,
      metaKey: event.metaKey,
      shiftKey: event.shiftKey,
      altKey: event.altKey,
      download: anchor.hasAttribute("download"),
    });
  }

  function navigateAnchor(anchor) {
    if (anchor.target && anchor.target !== "_self") window.open(anchor.href, anchor.target, "noopener");
    else location.assign(anchor.href);
  }

  if (!window.__clarifiInjected) {
    window.__clarifiInjected = true;
    ensureStyles();
    refreshPreferences();
    const tooltip = ensureFloating("clarifi-tooltip");
    const preview = ensureFloating("clarifi-link-preview");

    document.addEventListener("mouseover", (event) => {
      if (siteSnoozed) return;
      const flagged = event.target.closest(".clarifi-flagged");
      if (flagged && !flagged.classList.contains("clarifi-muted")) {
        tooltip.replaceChildren();
        appendText(tooltip, "strong", `${flagged.dataset.clarifiRisk} - ${flagged.dataset.clarifiFlag}`);
        appendText(tooltip, "span", flagged.dataset.clarifiReason);
        tooltip.classList.add("visible");
        return;
      }

      const anchor = event.target.closest("a[href]");
      if (!anchor || !anchor.href?.startsWith("http")) return;
      if (event.relatedTarget && anchor.contains(event.relatedTarget)) return;
      clearTimeout(hoverTimer);
      lastHoverUrl = anchor.href;
      lastHoverResult = localLinkResult(anchor);
      if (ClariFiScoring.shouldShowRiskIndicator(lastHoverResult)) {
        renderLinkPreview(lastHoverResult, anchor.href);
        preview.classList.add("visible");
        showStickyLinkWarning(lastHoverResult, anchor.href);
      } else {
        preview.classList.remove("visible");
        document.getElementById("clarifi-link-sticky")?.remove();
      }
      if (!ClariFiScoring.shouldPreflightLink({
        href: anchor.href,
        sourceUrl: location.href,
        localResult: lastHoverResult,
      })) return;
      hoverTimer = setTimeout(async () => {
        const result = await checkLink(anchor.href, anchor, "preflight");
        if (result && lastHoverUrl === anchor.href) {
          lastHoverResult = result;
          if (ClariFiScoring.shouldShowRiskIndicator(result)) {
            renderLinkPreview(result, anchor.href);
            preview.classList.add("visible");
            showStickyLinkWarning(result, anchor.href);
          } else {
            preview.classList.remove("visible");
            document.getElementById("clarifi-link-sticky")?.remove();
          }
        }
      }, 450);
    }, true);

    document.addEventListener("mousemove", (event) => {
      moveFloating(tooltip, event);
      moveFloating(preview, event);
    }, true);

    document.addEventListener("mouseout", (event) => {
      if (!event.target.closest(".clarifi-flagged")) tooltip.classList.remove("visible");
      const anchor = event.target.closest("a[href]");
      if (anchor && event.relatedTarget && anchor.contains(event.relatedTarget)) return;
      if (anchor) {
        clearTimeout(hoverTimer);
        preview.classList.remove("visible");
      }
    }, true);

    document.addEventListener("click", (event) => {
      if (siteSnoozed) return;
      if (
        activePageIntervention &&
        !pageInterventionBypassed &&
        !event.target.closest("#clarifi-shield,#clarifi-page-warning,#clarifi-link-sticky,#clarifi-tooltip,#clarifi-link-preview")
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
      const anchor = event.target.closest("a[href]");
      if (!anchor || !anchor.href?.startsWith("http")) return;
      if (shouldRespectNativeClick(event, anchor)) return;
      if (approvedLinks.has(anchor)) {
        approvedLinks.delete(anchor);
        return;
      }
      const result = lastHoverUrl === anchor.href && lastHoverResult ? lastHoverResult : localLinkResult(anchor);
      if (shouldInterceptClick(anchor, result)) {
        event.preventDefault();
        event.stopPropagation();
        showDecisionModal(result, () => navigateAnchor(anchor));
        return;
      }
      if (!ClariFiScoring.shouldPreflightLink({ href: anchor.href, sourceUrl: location.href, localResult: result }) || pendingLinks.has(anchor)) return;
      event.preventDefault();
      event.stopPropagation();
      pendingLinks.add(anchor);
      let settled = false;
      const fallback = setTimeout(() => {
        if (settled) return;
        settled = true;
        pendingLinks.delete(anchor);
        navigateAnchor(anchor);
      }, 700);
      checkLink(anchor.href, anchor, "click").then((checked) => {
        if (settled) return;
        settled = true;
        clearTimeout(fallback);
        pendingLinks.delete(anchor);
        if (!checked || checked.level === "Low") {
          navigateAnchor(anchor);
          return;
        }
        if (checked.level === "High") {
          showDecisionModal(checked, () => navigateAnchor(anchor));
          return;
        }
        approvedLinks.add(anchor);
        showStickyLinkWarning(checked, anchor.href);
      });
    }, true);

    document.addEventListener("focusin", (event) => {
      if (siteSnoozed) return;
      const input = event.target.closest("input, textarea");
      if (!input || muted || approvedInputs.has(input)) return;
      const label = fieldLabel(input);
      const sensitive = input.type === "password" || SENSITIVE_FORM_FIELDS.some((rx) => rx.test(label));
      if (!sensitive) return;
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
      if (result.level === "Low") return;
      result.url = location.href;
      result.scamType = result.scamType || "credential or payment shield";
      showDecisionModal(result, () => {
        approvedInputs.add(input);
        input.focus();
      });
    }, true);

    document.addEventListener("submit", (event) => {
      if (siteSnoozed) return;
      const form = event.target.closest("form");
      if (!form || muted || approvedForms.has(form)) return;
      const fields = [...form.querySelectorAll("input,textarea,select")];
      const fieldTypes = fields.map((field) => `${field.type || ""} ${fieldLabel(field)}`);
      if (!fieldTypes.some((field) => SENSITIVE_FORM_FIELDS.some((rx) => rx.test(field)))) return;
      const result = ClariFiScoring.scoreInteractionRisk({
        type: "form_submit",
        url: location.href,
        currentUrl: location.href,
        formActionUrl: form.action || "",
        localText: visibleText(form).slice(0, 1600),
        fieldTypes,
        pageType: currentPageType(),
      });
      if (result.level !== "High") return;
      event.preventDefault();
      event.stopPropagation();
      result.url = location.href;
      showDecisionModal(result, () => {
        approvedForms.add(form);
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
        document.querySelectorAll(".clarifi-flagged").forEach((el) => el.classList.add("clarifi-muted"));
      }
      if (msg.type === "UNMUTE_SITE") {
        muted = false;
        document.querySelectorAll(".clarifi-flagged").forEach((el) => el.classList.remove("clarifi-muted"));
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
      const relevantChange = records.some((record) => [...record.addedNodes].some((node) => {
        if (node.nodeType === Node.ELEMENT_NODE && (isClariFiUiElement(node) || isDemoOrExampleElement(node))) return false;
        if (node.nodeType === Node.TEXT_NODE) {
          if (isClariFiUiElement(node.parentElement) || isDemoOrExampleElement(node.parentElement)) return false;
          return ClariFiScoring.hasNotificationPermissionTrap(node.textContent || "") ||
            hasScarewareActionPattern(node.parentElement?.textContent || node.textContent || "");
        }
        if (node.nodeType !== Node.ELEMENT_NODE) return false;
        if (node.matches?.(popupSelector) || node.querySelector?.(popupSelector)) return true;
        const changedText = visualEvidenceText(node, 2400);
        const visualVerification = ClariFiScoring.scoreVisualVerificationTrap({
          url: location.href,
          localText: changedText,
          pageType: currentPageType(changedText),
          overlayLike: isOverlayLikeElement(node),
          sparsePage: false,
          actionControl: hasPermissionActionControl(node),
          visualSurface: hasVisualSurface(node),
        });
        return ClariFiScoring.hasNotificationPermissionTrap(changedText) ||
          hasScarewareActionPattern(changedText) ||
          visualVerification.level === "High";
      }));
      if (!relevantChange) return;
      scheduleScan(600);
    });
    observer.observe(document.documentElement, {
      childList: true,
      characterData: true,
      subtree: true,
    });
    setInterval(() => {
      if (location.href !== lastUrl) {
        lastUrl = location.href;
        snoozeStateLoaded = false;
        chrome.runtime.sendMessage({ type: "SCAN_INVALIDATED" });
        clearPassiveArtifacts();
        scheduleScan(250);
      }
    }, 1000);
  }

  window.__clarifiRunScan = scanPage;
})();
