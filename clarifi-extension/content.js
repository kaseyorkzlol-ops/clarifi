// ClariFi content.js - pre-click and high-risk action protection.

(function () {
  const URGENCY_PATTERNS = [
    /expires?\s+in\s+\d+/i,
    /\d+:\d{2}\s*(remaining|left|to claim)/i,
    /act\s+now/i,
    /limited\s+time/i,
    /only\s+\d+\s+left/i,
    /claim\s+(your|reward|prize)\s+before/i,
    /don'?t\s+miss/i,
    /last\s+chance/i,
    /hurry[!.]/i,
    /urgent\s+(action|required)/i,
  ];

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

  const DECEPTIVE_BUTTON_PATTERNS = [
    /no\s+thanks,?\s+i\s+don'?t\s+want/i,
    /claim\s+(before|now|today|it'?s)/i,
    /verify\s+(my\s+)?identity/i,
    /complete\s+verification/i,
    /unlock\s+(my\s+)?reward/i,
    /yes[!,]\s+give\s+me/i,
    /skip\s+and\s+(lose|forfeit)/i,
    /restore\s+access/i,
  ];

  const HIGH_VALUE_FLOW_PATTERNS = [
    /login/i,
    /sign\s*in/i,
    /password/i,
    /payment/i,
    /checkout/i,
    /billing/i,
    /wallet/i,
    /crypto/i,
    /account\s+recovery/i,
    /verify\s+identity/i,
  ];

  const TRUSTED_DOMAINS = [
    "google.com", "youtube.com", "github.com", "apple.com", "microsoft.com",
    "amazon.com", "wikipedia.org", "reddit.com", "x.com", "linkedin.com",
    "facebook.com", "instagram.com", "netflix.com", "spotify.com", "chase.com",
    "bankofamerica.com", "wellsfargo.com", "irs.gov", "ssa.gov", "paypal.com",
    "usps.com", "icloud.com", "gmail.com", "outlook.com",
  ];

  const EXPLANATIONS = {
    urgency: "Urgency language is only risky when it appears with payment, account, identity, reward, delivery, or credential pressure.",
    "sensitive-form": "This field asks for credentials or financial identity data. ClariFi only interrupts here because loss is possible.",
    "deceptive-cta": "Button copy uses pressure or manipulation language instead of clearly explaining the next step.",
    "link-mismatch": "Visible domain differs from the link destination. This can disguise phishing or redirect chains.",
    "high-value-flow": "This page appears to handle credentials, money, or account recovery. ClariFi is watching this moment more closely.",
  };

  let lastHoverUrl = "";
  let lastHoverResult = null;
  let muted = false;
  let scanTimer = null;
  let lastUrl = location.href;
  const approvedInputs = new WeakSet();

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
  }

  function visibleText(node) {
    return (node?.textContent || node?.value || "").trim().replace(/\s+/g, " ");
  }

  function closestMeaningfulContainer(node) {
    return node?.closest?.("form,[role='dialog'],dialog,.modal,.checkout,.login,.card,article,section,li,div[data-testid],div[role='article'],div[jscontroller]") || node || document.body;
  }

  function localContextFor(node) {
    const container = closestMeaningfulContainer(node);
    return visibleText(container).slice(0, 1200);
  }

  function currentPageType(pageText = "") {
    return ClariFiScoring.detectPageType({
      url: location.href,
      title: document.title,
      text: pageText || visibleText(document.body).slice(0, 6000),
      dom: document.body?.innerHTML?.slice(0, 4000) || "",
    });
  }

  function currentHost() {
    return location.hostname.replace(/^www\./, "").toLowerCase();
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
      host === "discord.com"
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

  function isTrustedCurrentPage() {
    return ClariFiScoring.isTrusted(location.href);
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
    const text = visibleText(node).slice(0, 120);
    const flag = { ...signal, risk: signal.level, reason: signal.detail || signal.reason, text: signal.text || text };
    flags.push(flag);
    node.dataset.clarifiFlag = signal.type;
    node.dataset.clarifiRisk = inlineRiskLabel(signal.level);
    node.dataset.clarifiReason = signal.detail || signal.reason;
    node.classList.add("clarifi-flagged", `clarifi-risk-${signal.level.toLowerCase()}`);
    if (muted) node.classList.add("clarifi-muted");
  }

  function pageLooksHighValue() {
    const text = `${location.href} ${visibleText(document.body).slice(0, 5000)}`;
    return HIGH_VALUE_FLOW_PATTERNS.some((rx) => rx.test(text));
  }

  function isOverlayLikeElement(el) {
    if (!el || el.id?.startsWith("clarifi")) return false;
    const style = getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const viewportArea = Math.max(1, window.innerWidth * window.innerHeight);
    const areaRatio = (Math.max(0, rect.width) * Math.max(0, rect.height)) / viewportArea;
    const fixedOrSticky = style.position === "fixed" || style.position === "sticky";
    const highZ = Number.parseInt(style.zIndex || "0", 10) >= 100 || style.zIndex === "auto";
    const centeredModal = rect.width >= 240 && rect.height >= 80 && rect.left > 40 && rect.right < window.innerWidth - 40;
    return fixedOrSticky && highZ && (areaRatio > 0.08 || centeredModal);
  }

  function collectPopupCandidates() {
    const candidates = new Set();
    document.querySelectorAll("[role='dialog'],dialog,.modal,.popup,.overlay,.interstitial,[aria-modal='true'],[class*='modal'],[class*='popup'],[class*='overlay']").forEach((el) => candidates.add(el));
    document.querySelectorAll("div,section,aside,main").forEach((el) => {
      if (isOverlayLikeElement(el)) candidates.add(el);
    });
    return [...candidates].filter((el) => {
      const text = visibleText(el);
      return text.length >= 12 && /allow|robot|notification|vpn|download|private|securely|virus|malware|support|browser|scan/i.test(text);
    }).slice(0, 8);
  }

  function scanPage() {
    ensureStyles();
    clearFlags();
    const flags = [];
    const pageText = visibleText(document.body).slice(0, 8000);
    const pageType = currentPageType(pageText);
    const passiveSurface = isPassiveSurface(pageType);
    const highValueFlow = pageLooksHighValue();
    const trusted = isTrustedCurrentPage();
    const popupSignals = [];
    collectPopupCandidates().forEach((el) => {
      const text = visibleText(el).slice(0, 1400);
      const score = ClariFiScoring.scorePredatoryPopup({ localText: text, overlayLike: true, pageType });
      score.signals.filter((signal) => signal.level !== "Low").forEach((signal) => {
        popupSignals.push(signal);
        if (!passiveSurface) flagNode(flags, el, signal);
      });
    });

    if (passiveSurface && !popupSignals.length) {
      clearPassiveArtifacts();
      const result = {
        url: location.href,
        title: document.title,
        score: 0,
        level: "Low",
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
        timestamp: Date.now(),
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

    if (!passiveSurface) {
      document.querySelectorAll("h1,h2,h3,h4,p,span,div").forEach((el) => {
        if (el.id?.startsWith("clarifi") || el.children.length > 12) return;
        const text = visibleText(el);
        if (text && URGENCY_PATTERNS.some((rx) => rx.test(text))) {
          const signal = ClariFiScoring.classifyUrgency(text, localContextFor(el));
          if (signal && signal.level !== "Low") flagNode(flags, el, signal);
        }
      });
    }

    if (!passiveSurface) {
      document.querySelectorAll("input, textarea").forEach((el) => {
        const label = fieldLabel(el);
        const sensitiveType = el.type === "password" || /password|email|tel|number/.test(el.type || "");
        if ((label && SENSITIVE_FORM_FIELDS.some((rx) => rx.test(label))) || (highValueFlow && sensitiveType)) {
          const formText = localContextFor(el);
          const action = ClariFiScoring.scoreSensitiveAction({
            currentUrl: location.href,
            formText,
            fieldTypes: [label, el.type],
            pageType,
          });
          const signal = action.signals.find((item) => item.type === "sensitive-form");
          if (signal && action.level !== "Low") flagNode(flags, el, signal);
        }
      });
    }

    if (!passiveSurface) {
      document.querySelectorAll("button, a[role='button'], input[type='submit'], input[type='button']").forEach((el) => {
        const text = visibleText(el);
        if (text && DECEPTIVE_BUTTON_PATTERNS.some((rx) => rx.test(text))) {
          flagNode(flags, el, ClariFiScoring.makeSignal(
            "deceptive-cta",
            /claim|verify|unlock|restore/i.test(text) ? "Medium" : "Low",
            /claim|verify|unlock|restore/i.test(text) ? 14 : 6,
            "Pressure CTA",
            EXPLANATIONS["deceptive-cta"],
            { source: "DOM scan", category: "cta", text }
          ));
        }
      });
    }

    if (!passiveSurface) {
      document.querySelectorAll("a[href]").forEach((el) => {
        try {
          const visible = visibleText(el);
          if (!visible || !el.href.startsWith("http")) return;
          const visibleHost = visibleHostFromText(visible);
          const signal = ClariFiScoring.analyzeLinkMismatch(el.href, visibleHost, { sourceUrl: location.href, visibleText: visible });
          if (signal) flagNode(flags, el, signal);
        } catch (_) {}
      });
    }

    if (highValueFlow && !trusted && !passiveSurface) {
      flags.push(ClariFiScoring.makeSignal(
        "high-value-flow",
        "Medium",
        14,
        "High-value account or payment flow",
        EXPLANATIONS["high-value-flow"],
        { source: "DOM scan", category: "flow", text: normalizeHost(location.href) }
      ));
    }

    if (passiveSurface && flags.length > 0) {
      flags.length = 0;
      clearFlags();
    }

    const scored = ClariFiScoring.scorePage({
      url: location.href,
      pageText,
      domSignals: passiveSurface ? popupSignals : [...flags, ...popupSignals],
      externalSignals: [],
      pageType,
      title: document.title,
      dom: document.body?.innerHTML?.slice(0, 4000) || "",
    });
    const result = {
      url: location.href,
      title: document.title,
      score: scored.score,
      level: scored.level,
      pageType,
      scanStatus: "complete",
      flags: ClariFiScoring.dedupeSignals(passiveSurface ? popupSignals : [...flags, ...popupSignals]),
      pageText,
      highValueFlow,
      combination: scored.combination,
      scamType: scored.scamType,
      timestamp: Date.now(),
    };
    if ((pageType === "permission_trap" || pageType === "predatory_popup" || popupSignals.length) && scored.level === "High") {
      showPageWarning({
        ...result,
        signals: scored.signals,
        recommendation: scored.signals.some((signal) => signal.type === "notification-trap")
          ? "Do not click Allow or enable browser notifications. Real CAPTCHA checks do not need notification permission."
          : "Do not download software or accept a security prompt from this popup. Close the tab and navigate directly to the official site if needed.",
      });
    } else {
      document.getElementById("clarifi-page-warning")?.remove();
    }
    chrome.runtime.sendMessage({ type: "SCAN_RESULT", data: result });
    debugScan({
      pageType,
      passiveSurface: false,
      scanStatus: "complete",
      flaggedNodes: flags.length,
    });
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

  function checkLink(url, anchor) {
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
        },
      }, (response) => resolve(response?.result || null));
    });
  }

  function renderLinkPreview(result, url) {
    const preview = ensureFloating("clarifi-link-preview");
    if (!result) {
      preview.innerHTML = `<strong>Checking link</strong><span class="clarifi-preview-url">${url}</span>`;
      return;
    }
    const label = result.level === "High" ? "High-risk click" : result.level === "Medium" ? "Check before opening" : "No major pre-click risk";
    const reason = result.signals?.find((signal) => signal.level === "High" || signal.level === "Medium");
    preview.innerHTML = `
      <strong>${label} - ${result.scamType || "link intent"}</strong>
      ${reason ? reason.detail : result.recommendation}
      <span class="clarifi-preview-url">${url}</span>
    `;
  }

  function showStickyLinkWarning(result, url) {
    if (!result || result.score < 25 || muted) return;
    let node = document.getElementById("clarifi-link-sticky");
    if (!node) {
      node = document.createElement("div");
      node.id = "clarifi-link-sticky";
      document.body.appendChild(node);
    }
    const reason = result.signals?.find((signal) => signal.level === "High" || signal.level === "Medium");
    node.innerHTML = `
      <button type="button" aria-label="Dismiss ClariFi link warning">x</button>
      <strong>${result.level === "High" ? "High-risk link" : "Caution: check this link"}</strong>
      <p>${reason ? `${reason.label}: ${reason.detail}` : result.recommendation}</p>
      <span class="clarifi-preview-url">${url}</span>
    `;
    node.querySelector("button").addEventListener("click", () => node.remove(), { once: true });
  }

  function showPageWarning(result) {
    if (muted) return;
    let warning = document.getElementById("clarifi-page-warning");
    if (!warning) {
      warning = document.createElement("div");
      warning.id = "clarifi-page-warning";
      document.body.appendChild(warning);
    }
    const signals = (result.signals || [])
      .filter((signal) => signal.level === "High" || signal.level === "Medium")
      .slice(0, 3);
    warning.innerHTML = `
      <button type="button" aria-label="Dismiss ClariFi warning">×</button>
      <strong>High risk: ${result.scamType || "permission trap"}</strong>
      <p>${result.recommendation || "This page is trying to push a risky browser action."}</p>
      <ul>
        ${signals.map((signal) => `<li>${signal.label}: ${signal.detail}</li>`).join("") || "<li>The page asks for a browser permission before showing real content.</li>"}
      </ul>
    `;
    warning.querySelector("button").addEventListener("click", () => warning.remove(), { once: true });
  }

  function showDecisionModal(result, onProceed) {
    let shield = document.getElementById("clarifi-shield");
    if (!shield) {
      shield = document.createElement("div");
      shield.id = "clarifi-shield";
      document.body.appendChild(shield);
    }
    const topSignals = (result.signals || [])
      .filter((signal) => signal.level === "High" || signal.level === "Medium")
      .slice(0, 3);
    shield.innerHTML = `
      <div class="clarifi-modal" role="dialog" aria-modal="true" aria-label="ClariFi risk warning">
        <h2>ClariFi stopped a risky moment</h2>
        <p>${result.recommendation}</p>
        <ul>
          ${topSignals.map((signal) => `<li>${signal.label}: ${signal.detail}</li>`).join("") || "<li>This action happens on an untrusted or unusual destination.</li>"}
        </ul>
        <div class="clarifi-modal-actions">
          <button class="clarifi-cancel" type="button">Stay here</button>
          <button class="clarifi-proceed" type="button">Proceed anyway</button>
        </div>
      </div>
    `;
    shield.classList.add("visible");
    shield.querySelector(".clarifi-cancel").addEventListener("click", () => shield.classList.remove("visible"), { once: true });
    shield.querySelector(".clarifi-proceed").addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "LOG_OVERRIDE", url: result.url, score: result.score, level: result.level, scamType: result.scamType });
      shield.classList.remove("visible");
      onProceed();
    }, { once: true });
  }

  function shouldInterceptClick(anchor, result) {
    if (!result) return false;
    const targetHost = (() => {
      try { return normalizeHost(anchor.href); } catch (_) { return ""; }
    })();
    const currentHost = (() => {
      try { return normalizeHost(location.href); } catch (_) { return ""; }
    })();
    return result.score >= 60 || (result.score >= 30 && targetHost !== currentHost);
  }

  if (!window.__clarifiInjected) {
    window.__clarifiInjected = true;
    ensureStyles();
    const tooltip = ensureFloating("clarifi-tooltip");
    const preview = ensureFloating("clarifi-link-preview");

    document.addEventListener("mouseover", async (event) => {
      const flagged = event.target.closest(".clarifi-flagged");
      if (flagged && !flagged.classList.contains("clarifi-muted")) {
        tooltip.innerHTML = `<strong>${flagged.dataset.clarifiRisk} - ${flagged.dataset.clarifiFlag}</strong>${flagged.dataset.clarifiReason}`;
        tooltip.classList.add("visible");
        return;
      }

      const anchor = event.target.closest("a[href]");
      if (!anchor || !anchor.href?.startsWith("http")) return;
      lastHoverUrl = anchor.href;
      lastHoverResult = null;
      renderLinkPreview(null, anchor.href);
      preview.classList.add("visible");
      const result = await checkLink(anchor.href, anchor);
      if (lastHoverUrl === anchor.href) {
        lastHoverResult = result;
        renderLinkPreview(result, anchor.href);
        showStickyLinkWarning(result, anchor.href);
      }
    }, true);

    document.addEventListener("mousemove", (event) => {
      moveFloating(tooltip, event);
      moveFloating(preview, event);
    }, true);

    document.addEventListener("mouseout", (event) => {
      if (!event.target.closest(".clarifi-flagged")) tooltip.classList.remove("visible");
      if (!event.target.closest("a[href]")) preview.classList.remove("visible");
    }, true);

    document.addEventListener("click", async (event) => {
      const anchor = event.target.closest("a[href]");
      if (!anchor || !anchor.href?.startsWith("http")) return;
      event.preventDefault();
      event.stopPropagation();
      const result = lastHoverUrl === anchor.href && lastHoverResult ? lastHoverResult : await checkLink(anchor.href, anchor);
      if (!shouldInterceptClick(anchor, result)) {
        if (anchor.target === "_blank" || event.metaKey || event.ctrlKey) {
          window.open(anchor.href, "_blank", "noopener");
        } else {
          location.href = anchor.href;
        }
        return;
      }
      showDecisionModal(result, () => {
        if (anchor.target === "_blank") {
          window.open(anchor.href, "_blank", "noopener");
        } else {
          location.href = anchor.href;
        }
      });
    }, true);

    document.addEventListener("focusin", (event) => {
      const input = event.target.closest("input, textarea");
      if (!input || muted || approvedInputs.has(input)) return;
      const label = fieldLabel(input);
      const sensitive = input.type === "password" || SENSITIVE_FORM_FIELDS.some((rx) => rx.test(label));
      if (!sensitive) return;
      const pageText = visibleText(document.body).slice(0, 8000);
      const pageType = currentPageType(pageText);
      const formText = localContextFor(input);
      const result = ClariFiScoring.scoreSensitiveAction({
        currentUrl: location.href,
        formText,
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

    chrome.runtime.onMessage.addListener((msg) => {
      if (msg.type === "RUN_SCAN") scanPage();
      if (msg.type === "MUTE_SITE") {
        muted = true;
        document.querySelectorAll(".clarifi-flagged").forEach((el) => el.classList.add("clarifi-muted"));
      }
      if (msg.type === "UNMUTE_SITE") {
        muted = false;
        document.querySelectorAll(".clarifi-flagged").forEach((el) => el.classList.remove("clarifi-muted"));
      }
    });

    scanPage();
    [1000, 3000, 7000].forEach((delay) => setTimeout(scanPage, delay));
    const observer = new MutationObserver(() => {
      clearTimeout(scanTimer);
      scanTimer = setTimeout(scanPage, 800);
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
    setInterval(() => {
      if (location.href !== lastUrl) {
        lastUrl = location.href;
        clearPassiveArtifacts();
        setTimeout(scanPage, 250);
      }
    }, 1000);
  }

  window.__clarifiRunScan = scanPage;
})();
