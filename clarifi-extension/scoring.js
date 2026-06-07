// ClariFi shared scoring helpers.
// This file is written as a tiny UMD module so it can run in MV3, content scripts, and Node tests.

(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ClariFiScoring = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  const TRUSTED_DOMAINS = [
    "google.com", "gmail.com", "youtube.com", "github.com", "apple.com", "icloud.com",
    "microsoft.com", "live.com", "office.com", "outlook.com", "amazon.com", "wikipedia.org",
    "reddit.com", "x.com", "linkedin.com", "facebook.com", "instagram.com", "netflix.com",
    "spotify.com", "chase.com", "bankofamerica.com", "wellsfargo.com", "irs.gov", "ssa.gov",
    "paypal.com", "usps.com", "slack.com", "commonapp.org", "espn.com", "mlb.com", "mlb.tv", "yahoo.com",
    "openai.com", "chatgpt.com", "coursera.org", "coursera.com",
  ];

  const TRACKING_DOMAINS = [
    "google.com", "googleadservices.com", "doubleclick.net", "mailchimp.com", "list-manage.com",
    "sendgrid.net", "hubspotlinks.com", "mandrillapp.com", "salesforce.com", "constantcontact.com",
  ];

  const SHORTENER_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rebrand.ly", "cutt.ly", "is.gd",
    "buff.ly", "lnkd.in", "tiny.cc", "shorturl.at", "rb.gy",
  ];

  const SUSPICIOUS_TLDS = [".xyz", ".top", ".click", ".loan", ".work", ".gq", ".ml", ".cf", ".tk", ".zip", ".mov"];

  const BRAND_TARGETS = [
    { brand: "Amazon", domains: ["amazon.com"], tokens: ["amazon", "prime", "aws"] },
    { brand: "Apple", domains: ["apple.com", "icloud.com"], tokens: ["apple", "icloud"] },
    { brand: "Microsoft", domains: ["microsoft.com", "live.com", "office.com", "outlook.com"], tokens: ["microsoft", "office", "outlook", "onedrive"] },
    { brand: "Google", domains: ["google.com", "gmail.com"], tokens: ["google", "gmail", "workspace"] },
    { brand: "PayPal", domains: ["paypal.com"], tokens: ["paypal"] },
    { brand: "Chase", domains: ["chase.com"], tokens: ["chase"] },
    { brand: "Bank of America", domains: ["bankofamerica.com"], tokens: ["bankofamerica", "bofa"] },
    { brand: "Wells Fargo", domains: ["wellsfargo.com"], tokens: ["wellsfargo"] },
    { brand: "IRS", domains: ["irs.gov"], tokens: ["irs", "taxrefund", "tax refund"] },
    { brand: "SSA", domains: ["ssa.gov"], tokens: ["ssa", "social security"] },
    { brand: "USPS", domains: ["usps.com"], tokens: ["usps", "postal", "package"] },
    { brand: "Slack", domains: ["slack.com"], tokens: ["slack"] },
    { brand: "Common App", domains: ["commonapp.org"], tokens: ["common app", "commonapp"] },
  ];

  const PROTECTED_VISIBLE_DOMAINS = new Set(BRAND_TARGETS.flatMap((target) => target.domains));

  const URGENCY_PATTERNS = [
    /expires?\s+(in|within|soon|today|tonight|tomorrow|\d+)/i,
    /\d+:\d{2}\s*(remaining|left|to claim)?/i,
    /act\s+now/i,
    /limited\s+time/i,
    /only\s+\d+\s+left/i,
    /don'?t\s+miss/i,
    /last\s+chance/i,
    /hurry[!.]?/i,
    /urgent\s+(action|required)/i,
    /immediately/i,
  ];

  const BENIGN_URGENCY_PATTERNS = [
    /sale|discount|coupon|promo|clearance|inventory|tickets?|event|webinar|class|course|registration|register by|deadline|appointment|reservation|open house|application deadline|campus|college|university|scholarship/i,
  ];

  const SCAM_CONTEXT_PATTERNS = [
    /reward|prize|winner|claim|gift card|free iphone|verification|verify (your )?(account|identity)|account suspended|unauthorized login|password reset|security code|otp|one[-\s]?time code|payment|billing|card update|refund pending|bank|wire transfer|zelle|cash app|venmo|crypto|bitcoin|wallet|seed phrase|irs|tax|government|delivery failed|shipping fee|package fee/i,
  ];

  const SENSITIVE_FIELD_PATTERNS = [
    /password|passcode|security code|otp|one[-\s]?time code|social security|\bssn\b|credit card|card number|\bcvv\b|routing|bank account|\bpin\b|seed phrase|recovery phrase|wallet/i,
  ];

  function safeUrl(url) {
    try {
      return new URL(url);
    } catch (_) {
      return null;
    }
  }

  function normalizeHost(urlOrHost) {
    const parsed = String(urlOrHost).includes("://") ? safeUrl(urlOrHost) : null;
    return (parsed ? parsed.hostname : String(urlOrHost)).replace(/^www\./, "").toLowerCase();
  }

  function getRegistrableDomain(urlOrHost) {
    const host = normalizeHost(urlOrHost);
    const parts = host.split(".").filter(Boolean);
    if (parts.length <= 2) return host;
    const suffix2 = parts.slice(-2).join(".");
    const suffix3 = parts.slice(-3).join(".");
    if (/^(co|com|org|net|ac|edu|gov)\.[a-z]{2}$/i.test(suffix2) && parts.length >= 3) return suffix3;
    return suffix2;
  }

  function isTrusted(url) {
    const host = normalizeHost(url);
    const registrable = getRegistrableDomain(host);
    return TRUSTED_DOMAINS.some((domain) => registrable === domain || host === domain || host.endsWith(`.${domain}`));
  }

  function isTrackingDomain(url) {
    const host = normalizeHost(url);
    const registrable = getRegistrableDomain(host);
    return TRACKING_DOMAINS.some((domain) => registrable === domain || host === domain || host.endsWith(`.${domain}`));
  }

  function detectPageType({ url, title, text, dom } = {}) {
    const parsed = safeUrl(url || "");
    const host = parsed?.hostname.replace(/^www\./, "").toLowerCase() || "";
    const path = `${parsed?.pathname || ""}${parsed?.search || ""}${parsed?.hash || ""}`;
    const haystack = `${title || ""} ${text || ""}`.toLowerCase().slice(0, 12000);
    const domHint = `${dom || ""}`.toLowerCase();

    if (host === "google.com" && parsed?.pathname === "/search") return "search_results";
    if (/^(www\.)?google\.[a-z.]+$/i.test(host) && parsed?.pathname === "/search") return "search_results";
    if (host === "mail.google.com") {
      const gmailListRoute = /#(inbox|category\/|search\/|sent|snoozed|starred|important|drafts|all|spam|trash)/.test(path);
      const gmailListDom = /role=.?(main|grid|row).?|aria-label=.?(inbox|primary|promotions|updates|message list)|data-tooltip=.?(refresh|more)|compose/.test(domHint);
      const openedMessageDom = /aria-label=.?(message body|reply|forward)|\bshow original\b|data-message-id|role=.?listitem.?/.test(domHint) && /reply|forward|from:|to:|subject/.test(haystack);
      if ((gmailListRoute || gmailListDom) && !openedMessageDom) return "webmail_inbox";
      if (openedMessageDom) return "email_message";
      return "webmail_inbox";
    }
    if (/outlook\.live\.com|outlook\.office\.com|mail\.yahoo\.com|proton\.me|protonmail\.com/.test(host)) {
      if (/inbox|message list|primary|promotions|updates/.test(haystack)) return "webmail_inbox";
      return "email_message";
    }
    if (/linkedin\.com$/.test(host) && /feed|jobs|learning|school|inbox|messaging|notifications|search/.test(`${path} ${haystack}`)) return "social_feed";
    if (/coursera\.(org|com)$/.test(host) && /learn|course|program|dashboard|assignments|grades|week|module|lecture/.test(`${path} ${haystack}`)) return "dashboard";
    if (/chatgpt\.com$|openai\.com$/.test(host) && /chat|gpts|library|projects|settings|history|conversation|docs|platform/.test(`${path} ${haystack}`)) return "dashboard";
    if (/click allow|press ["']?allow|allow to confirm|allow to prove|enable notifications|not a robot/.test(haystack)) return "permission_trap";
    if (/vpn is suggested|download the vpn|your browsing.*download activity|may be not private|virus detected|malware detected|browser locked|download now to continue|required download|security scan required/.test(haystack)) return "predatory_popup";
    if (/reddit\.com$|discord\.com$/.test(host)) return "social_feed";
    if (/facebook\.com|x\.com|twitter\.com|linkedin\.com|instagram\.com|threads\.net/.test(host) && /feed|home|timeline|inbox|messages|notifications|search|thread|comments/.test(`${path} ${haystack}`)) return "social_feed";
    if (/dashboard|admin|console|portal|inbox|notifications|activity|analytics/.test(`${path} ${haystack}`) && /table|list|row|filter|sort|settings|profile/.test(`${haystack} ${domHint}`)) return "dashboard";
    if (/article|byline|published|newsletter|reporting|read more|story/.test(`${haystack} ${domHint}`) && /scam|fraud|phishing|crypto|irs|password|bank|security/.test(haystack)) return "news_article";
    if (/checkout|payment|card number|billing address|cvv|place order/.test(`${path} ${haystack}`)) return "checkout_payment";
    if (/sign in|login|log in|password|two-factor|verification code/.test(haystack) || /login|signin|account/.test(path)) return "login_page";
    if (/<form/i.test(domHint) || /submit|contact form|application form|registration form/.test(haystack)) return "form_page";
    return "generic_page";
  }

  function isPassivePageType(pageType) {
    return ["search_results", "webmail_inbox", "social_feed", "dashboard", "news_article"].includes(pageType);
  }

  function levelFromScore(score, independentCount = 0, hasKnownBad = false) {
    if (score >= 60 && (hasKnownBad || independentCount >= 2)) return "High";
    if (score >= 25) return "Medium";
    return "Low";
  }

  function makeSignal(type, level, weight, label, detail, extra) {
    return {
      id: `${type}:${label}:${detail}`.toLowerCase().replace(/\s+/g, " ").slice(0, 180),
      type,
      risk: level,
      level,
      weight,
      label,
      detail,
      reason: detail,
      independent: extra?.independent !== false,
      source: extra?.source || "Heuristic",
      text: extra?.text || "",
      category: extra?.category || type,
      evidence: extra?.evidence || "",
    };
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

  function hasSensitiveFieldText(text) {
    return SENSITIVE_FIELD_PATTERNS.some((rx) => rx.test(text || ""));
  }

  function classifyUrgency(text, pageText) {
    const combined = `${text || ""} ${pageText || ""}`;
    if (!URGENCY_PATTERNS.some((rx) => rx.test(text || ""))) return null;
    const scamContext = SCAM_CONTEXT_PATTERNS.some((rx) => rx.test(combined));
    const sensitive = hasSensitiveFieldText(combined);
    const benign = BENIGN_URGENCY_PATTERNS.some((rx) => rx.test(combined));

    if (scamContext && sensitive) {
      return makeSignal(
        "urgency",
        "High",
        30,
        "Urgency plus sensitive request",
        "Urgency appears alongside account, payment, identity, or credential collection.",
        { category: "urgency", text }
      );
    }

    if (scamContext) {
      return makeSignal(
        "urgency",
        "Medium",
        16,
        "Urgency plus scam context",
        "Urgency appears alongside claim, verification, payment, delivery, crypto, banking, or government language.",
        { category: "urgency", text }
      );
    }

    if (benign) {
      return makeSignal(
        "urgency",
        "Low",
        4,
        "Benign deadline language",
        "This looks like normal sale, event, school, registration, appointment, or inventory timing.",
        { category: "urgency", text, independent: false }
      );
    }

    return makeSignal(
      "urgency",
      "Medium",
      9,
      "Unverified urgency",
      "Urgency language is present, but there is not enough scam context to treat it as high risk by itself.",
      { category: "urgency", text, independent: false }
    );
  }

  function detectBrandImpersonation(url, visibleText) {
    const host = normalizeHost(url);
    const registrable = getRegistrableDomain(host);
    const compactHost = host.replace(/[^a-z0-9]/g, "");
    const text = `${host} ${visibleText || ""}`.toLowerCase();
    const matches = [];

    BRAND_TARGETS.forEach((target) => {
      const official = target.domains.some((domain) => registrable === domain || host === domain || host.endsWith(`.${domain}`));
      if (official) return;
      const mentioned = target.tokens.some((token) => text.includes(token.toLowerCase()));
      const lookalike = target.domains.some((domain) => {
        const base = domain.split(".")[0].replace(/[^a-z0-9]/g, "");
        const candidate = compactHost.slice(0, Math.max(base.length + 2, base.length));
        return compactHost.includes(base) || levenshtein(candidate, base) <= 2 || /0|1|rn|vv/.test(compactHost) && levenshtein(compactHost.replace(/0/g, "o").replace(/1/g, "l").replace(/rn/g, "m").replace(/vv/g, "w"), base) <= 2;
      });
      if (mentioned || lookalike) matches.push({ brand: target.brand, reason: lookalike ? "lookalike domain" : "brand language on an untrusted domain" });
    });

    return matches;
  }

  function analyzeUrl(url, visibleText) {
    const parsed = safeUrl(url);
    if (!parsed) return [];
    const host = parsed.hostname.toLowerCase();
    const registrable = getRegistrableDomain(host);
    const path = `${parsed.pathname}${parsed.search}`;
    const signals = [];

    if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
      signals.push(makeSignal("url", "Medium", 16, "High-risk TLD", `The .${host.split(".").pop()} TLD is often abused for disposable scam domains.`, { source: "URL heuristics" }));
    }

    if (SHORTENER_DOMAINS.includes(registrable)) {
      signals.push(makeSignal("url", "Medium", 14, "Shortened link", "Shortened URLs hide the final destination until after the click.", { source: "Pre-click intent" }));
    }

    if (/^xn--/i.test(host) || host.includes(".xn--")) {
      signals.push(makeSignal("url", "High", 28, "Punycode hostname", "The hostname uses punycode, which can hide lookalike characters.", { source: "URL heuristics" }));
    }

    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) {
      signals.push(makeSignal("url", "High", 26, "IP-address host", "The page is hosted directly on an IP address instead of a recognizable domain.", { source: "URL heuristics" }));
    }

    const redirectParams = [...parsed.searchParams.keys()].filter((key) => /^(url|u|target|redirect|redirect_uri|next|dest|destination|to|continue)$/i.test(key));
    if (redirectParams.length && !isTrackingDomain(url)) {
      signals.push(makeSignal("url", "Medium", 14, "Redirect parameter", "The URL contains a redirect-style parameter that can send users through another destination.", { source: "Pre-click intent" }));
    }

    const hyphenCount = (host.match(/-/g) || []).length;
    const digitCount = (registrable.match(/\d/g) || []).length;
    if (hyphenCount >= 3 || digitCount >= 4 || /[a-z]{10,}\d{2,}|[a-z0-9]{18,}/i.test(registrable.replace(/\./g, ""))) {
      signals.push(makeSignal("url", "Medium", 15, "Random-looking domain", "The domain has excessive hyphens, numbers, or generated-looking text.", { source: "URL heuristics" }));
    }

    if (/claim|reward|prize|verify|billing|payment|card|wallet|refund|delivery|security|login|suspended/i.test(`${host}${path}`)) {
      signals.push(makeSignal("url", "Medium", 13, "Scam keyword in URL", "The domain or path contains account, reward, billing, delivery, or security keywords.", { source: "URL heuristics" }));
    }

    detectBrandImpersonation(url, visibleText).forEach((match) => {
      signals.push(makeSignal(
        "brand-impersonation",
        "High",
        30,
        `${match.brand} impersonation risk`,
        `This page references ${match.brand} from a non-official domain (${match.reason}).`,
        { source: "Brand impersonation", category: "brand" }
      ));
    });

    return dedupeSignals(signals);
  }

  function analyzePageText(pageText) {
    const text = pageText || "";
    const signals = [];
    const checks = [
      [/account suspended|verify immediately|unauthorized login|unusual sign.?in|security alert/i, "account-threat", "Account threat language", "The page uses account suspension, unauthorized login, or immediate verification language.", 24],
      [/refund pending|payment failed|billing update|card update|shipping fee|delivery failed|pay (a )?fee/i, "payment-pressure", "Payment or delivery fee pressure", "The page asks for billing, refund, card, or shipping-fee action.", 24],
      [/gift card|wire transfer|zelle|cash app|venmo|bitcoin|crypto|wallet|seed phrase|recovery phrase/i, "irreversible-payment", "Irreversible payment request", "The page asks for gift cards, wire transfer, crypto, wallet, seed phrase, or peer-to-peer payment.", 32],
      [/password|passcode|one[-\s]?time code|otp|security code|social security|\bssn\b|card number|\bcvv\b|routing number/i, "sensitive-data", "Sensitive data request", "The page requests credentials, security codes, identity data, or payment details.", 28],
      [/click allow|press ["']?allow|allow to confirm|allow to prove|not a robot|enable notifications/i, "notification-trap", "Notification permission trap", "The page tells the user to click Allow or enable notifications to prove they are not a robot.", 38],
      [/vpn is suggested|download the vpn|download vpn|your browsing.*download activity|may be not private|download.*securely|download now/i, "forced-download-ad", "Forced VPN/download prompt", "The page uses a modal or overlay to push a VPN or software download as a safety requirement.", 36],
      [/virus detected|malware detected|infected|browser locked|security scan required|call support|microsoft support|apple support/i, "scareware-popup", "Scareware support popup", "The page uses security-scare language to push a download, call, or support action.", 38],
    ];

    checks.forEach(([rx, type, label, detail, weight]) => {
      if (rx.test(text)) signals.push(makeSignal(type, weight >= 28 ? "High" : "Medium", weight, label, detail, { source: "Page text", category: type }));
    });

    return dedupeSignals(signals);
  }

  function analyzeAmbientText(pageText, pageType) {
    const textSignals = analyzePageText(pageText);
    if (pageType === "permission_trap" || pageType === "predatory_popup") return textSignals;
    if (isPassivePageType(pageType)) {
      return textSignals.filter((signal) => signal.type === "notification-trap");
    }
    return textSignals.filter((signal) => signal.type === "notification-trap");
  }

  function scorePermissionTrap({ localText, pageType } = {}) {
    const signals = analyzePageText(localText || "").filter((signal) => signal.type === "notification-trap");
    if (!signals.length) {
      return scoreSignals([], { pageType: pageType || "generic_page", pageText: localText || "" });
    }
    return scoreSignals(signals, { pageType: "permission_trap", pageText: localText || "" });
  }

  function scorePredatoryPopup({ localText, overlayLike, pageType } = {}) {
    const signals = analyzePageText(localText || "").filter((signal) => ["notification-trap", "forced-download-ad", "scareware-popup"].includes(signal.type));
    if (overlayLike && /download|vpn|allow|robot|virus|malware|support|security|private/i.test(localText || "")) {
      signals.push(makeSignal(
        "invasive-overlay",
        "High",
        30,
        "Invasive modal overlay",
        "The page blocks or blurs content while pushing a permission, download, VPN, or security action.",
        { source: "DOM overlay scan", category: "popup" }
      ));
    }
    if (!signals.length) return scoreSignals([], { pageType: pageType || "generic_page", pageText: localText || "" });
    const popupType = signals.some((signal) => signal.type === "notification-trap") ? "permission_trap" : "predatory_popup";
    return scoreSignals(signals, { pageType: popupType, pageText: localText || "" });
  }

  function visibleTextLooksLikeUrlClaim(text, visibleHost) {
    const normalized = String(text || "").trim();
    if (!normalized || !visibleHost) return false;
    const escaped = String(visibleHost).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (/https?:\/\//i.test(normalized) || /\bwww\./i.test(normalized)) return new RegExp(escaped, "i").test(normalized);
    return new RegExp(`^\\s*@?${escaped}(?:[/#?][^\\s]*)?\\s*$`, "i").test(normalized);
  }

  function analyzeLinkMismatch(href, visibleHost, options) {
    if (!href || !visibleHost) return null;
    const hrefDomain = getRegistrableDomain(href);
    const visibleDomain = getRegistrableDomain(visibleHost);
    const hrefHost = normalizeHost(href);
    const visible = normalizeHost(visibleHost);
    if (!hrefDomain || !visibleDomain) return null;
    if (hrefDomain === visibleDomain) return null;
    if (hrefHost.startsWith("m.") && hrefDomain === visibleDomain) return null;
    if (isTrackingDomain(href) && options?.sourceUrl && getRegistrableDomain(options.sourceUrl) === visibleDomain) return null;
    const sourceDomain = options?.sourceUrl ? getRegistrableDomain(options.sourceUrl) : "";
    const visibleClaimsTrustedBrand = BRAND_TARGETS.some((target) => target.domains.includes(visibleDomain));
    const explicitUrlClaim = visibleTextLooksLikeUrlClaim(options?.visibleText || "", visible);
    const protectedClaim = visibleClaimsTrustedBrand || PROTECTED_VISIBLE_DOMAINS.has(visibleDomain);

    if (sourceDomain && hrefDomain === sourceDomain && !protectedClaim && !explicitUrlClaim) return null;
    if (sourceDomain && hrefDomain === sourceDomain && !protectedClaim && visibleDomain !== hrefDomain) return null;
    if (!protectedClaim && !explicitUrlClaim) return null;

    return makeSignal(
      "link-mismatch",
      visibleClaimsTrustedBrand ? "High" : "Medium",
      visibleClaimsTrustedBrand ? 30 : 16,
      "Displayed destination mismatch",
      `Visible text shows ${visibleDomain}, but the link opens ${hrefDomain}.`,
      { source: "Pre-click intent", category: "link" }
    );
  }

  function dedupeSignals(signals) {
    const seen = new Map();
    signals.filter(Boolean).forEach((signal) => {
      const key = signal.id || `${signal.type}:${signal.label}:${String(signal.text || signal.detail).toLowerCase().slice(0, 80)}`;
      const existing = seen.get(key);
      if (!existing || (signal.weight || 0) > (existing.weight || 0)) seen.set(key, signal);
    });
    return [...seen.values()];
  }

  function classifyScamPattern(url, signals, pageText) {
    const text = `${url || ""} ${pageText || ""} ${signals.map((signal) => `${signal.label} ${signal.detail}`).join(" ")}`.toLowerCase();
    if (/click allow|enable notifications|not a robot|notification permission/.test(text)) return "notification permission trap";
    if (/vpn|download now|forced download|software download|download activity|not private/.test(text)) return "predatory download or VPN ad";
    if (/virus|malware|browser locked|call support|scareware/.test(text)) return "scareware support scam";
    if (/seed phrase|crypto|bitcoin|wallet|investment|guaranteed return|trading/.test(text)) return "investment or crypto fraud";
    if (/support|technician|call now|remote access|security alert/.test(text)) return "fake support scam";
    if (/package|delivery|postal|usps|shipping fee|missed shipment|tracking/.test(text)) return "delivery scam";
    if (/password|login|sign.?in|verify account|account recovery|credential|security code|otp/.test(text)) return "phishing login";
    if (/irs|tax|bank|paypal|microsoft|google|apple|amazon|school|portal|gov|brand impersonation/.test(text)) return "impersonation page";
    return signals.length ? "suspicious intent" : "no clear scam pattern";
  }

  function summarizeCombinations(signals) {
    const labels = [];
    if (signals.some((signal) => signal.type === "urgency")) labels.push("urgency");
    if (signals.some((signal) => /payment|billing|card|fee|refund/i.test(`${signal.label} ${signal.detail}`))) labels.push("payment request");
    if (signals.some((signal) => /password|credential|security code|ssn|sensitive/i.test(`${signal.label} ${signal.detail}`))) labels.push("sensitive data request");
    if (signals.some((signal) => signal.type === "brand-impersonation")) labels.push("brand impersonation");
    if (signals.some((signal) => signal.type === "link-mismatch")) labels.push("link mismatch");
    if (signals.some((signal) => signal.type === "url")) labels.push("suspicious URL");
    return labels.length > 1 ? labels.join(" + ") : labels[0] || "no major combination";
  }

  function scoreSignals(inputSignals, options) {
    const signals = dedupeSignals(inputSignals);
    const trusted = options?.trusted ?? (options?.url ? isTrusted(options.url) : false);
    const hasKnownBad = signals.some((signal) => /known bad|blocklist|safe browsing|phishtank|verified phishing|threat match/i.test(`${signal.source} ${signal.label}`) && (signal.weight || signal.score || 0) >= 35);
    const categories = new Set(signals.filter((signal) => signal.independent !== false && (signal.weight || signal.score || 0) >= 12).map((signal) => signal.category || signal.type));
    let score = signals.reduce((sum, signal) => sum + (signal.weight ?? signal.score ?? 0), 0);
    const pageType = options?.pageType || "generic_page";

    const hasUrgency = signals.some((signal) => signal.type === "urgency" && (signal.weight || 0) >= 8);
    const hasSensitive = signals.some((signal) => /sensitive|credential|password|security code|ssn|card/i.test(`${signal.type} ${signal.label} ${signal.detail}`));
    const hasPayment = signals.some((signal) => /payment|billing|card|fee|refund|wire|zelle|cash app|venmo|crypto|wallet/i.test(`${signal.type} ${signal.label} ${signal.detail}`));
    const hasBrand = signals.some((signal) => signal.type === "brand-impersonation");
    const hasUrlRisk = signals.some((signal) => signal.type === "url" && (signal.weight || 0) >= 13);

    if (hasUrgency && (hasSensitive || hasPayment || hasBrand)) score += 14;
    if (hasSensitive && (hasBrand || hasUrlRisk || !trusted)) score += 16;
    if (hasPayment && (hasUrlRisk || !trusted)) score += 12;
    if (trusted) score -= 18;
    if (isPassivePageType(pageType) && !hasKnownBad) score = Math.min(score, 24);
    if (pageType === "permission_trap" && signals.some((signal) => signal.type === "notification-trap")) score = Math.max(score, 72);
    if (pageType === "predatory_popup" && signals.some((signal) => ["forced-download-ad", "scareware-popup", "invasive-overlay"].includes(signal.type))) score = Math.max(score, 70);

    score = Math.max(0, Math.min(100, score));
    const level = pageType === "permission_trap" || pageType === "predatory_popup"
      ? levelFromScore(score, Math.max(categories.size, 2), hasKnownBad)
      : isPassivePageType(pageType) && !hasKnownBad
        ? "Low"
        : levelFromScore(score, categories.size, hasKnownBad);
    return {
      score,
      level,
      trusted,
      signals,
      combination: summarizeCombinations(signals),
      independentCount: categories.size,
      scamType: classifyScamPattern(options?.url || "", signals, options?.pageText || ""),
      pageType,
      safeReason: score < 25 ? safeReasonForPageType(pageType) : "",
    };
  }

  function safeReasonForPageType(pageType) {
    if (pageType === "search_results") return "Search results page: outbound links are checked individually.";
    if (pageType === "webmail_inbox") return "Webmail inbox: message previews are context only; opened links are checked individually.";
    if (pageType === "news_article") return "Article page: scam-related words are treated as discussion context.";
    if (pageType === "social_feed") return "Feed page: posts are context only; outbound links are checked individually.";
    if (pageType === "dashboard") return "Dashboard page: rows and widgets are context only; risky actions are checked individually.";
    return "No risky interaction detected.";
  }

  function scorePage({ url, pageText, domSignals, externalSignals, pageType, title, dom }) {
    const detectedPageType = pageType || detectPageType({ url, title, text: pageText, dom });
    const urlSignals = analyzeUrl(url, "");
    const textSignals = analyzeAmbientText(pageText, detectedPageType);
    const ambientDomSignals = isPassivePageType(detectedPageType) ? [] : (domSignals || []);
    const meaningfulSignals = [...ambientDomSignals, ...urlSignals, ...textSignals, ...(externalSignals || [])];
    const trusted = isTrusted(url);
    const hasTrustedBypassSignal = meaningfulSignals.some((signal) => {
      const weight = signal.weight ?? signal.score ?? 0;
      return weight >= 35 && /known bad|safe browsing|threat match|notification|forced-download|scareware|invasive-overlay|sensitive-form/i.test(`${signal.source} ${signal.type} ${signal.label}`);
    });
    if (trusted && !hasTrustedBypassSignal && detectedPageType !== "permission_trap" && detectedPageType !== "predatory_popup") {
      return {
        ...scoreSignals([], { url, pageText: "", pageType: detectedPageType }),
        score: 0,
        level: "Low",
        trusted: true,
        signals: [],
        combination: "no major combination",
        scamType: "context only / no scam detected",
        urlSignals: [],
        textSignals: [],
        pageType: detectedPageType,
        safeReason: "Trusted reputable page: ClariFi ignores topic words and checks risky interactions only.",
      };
    }
    return {
      ...scoreSignals(meaningfulSignals, { url, pageText, pageType: detectedPageType }),
      urlSignals,
      textSignals,
      pageType: detectedPageType,
    };
  }

  function scoreLink({ url, visibleText, visibleHost, sourceUrl, localContext, pageType, externalSignals }) {
    const mismatch = analyzeLinkMismatch(url, visibleHost, { sourceUrl, visibleText });
    const contextText = `${visibleText || ""} ${localContext || ""}`;
    const riskyLocalContext = /urgent|verify|account|payment|pay|fee|billing|refund|scholarship|award|internship|job|password|login|otp|security code|card|bank|wallet|seed phrase|irs|tax|shipping|delivery/i.test(contextText)
      ? [makeSignal("interaction-context", "Medium", 16, "Risky local link context", "The nearby text contains verification, payment, login, scholarship/job, delivery, tax, or sensitive-action language.", { source: "Local context", category: "context" })]
      : [];
    const signals = [
      ...analyzeUrl(url, contextText),
      ...(mismatch ? [mismatch] : []),
      ...riskyLocalContext,
      ...(externalSignals || []),
    ];
    const scored = scoreSignals(signals, { url, pageText: contextText, pageType: "generic_page" });
    return {
      ...scored,
      evidence: scored.signals,
      recommendation: scored.score >= 60
        ? "Do not open this link unless you can verify the destination independently."
        : scored.score >= 25
          ? "Check the destination before opening."
          : "No suspicious destination signals found.",
      safeReason: scored.score < 25 ? "Destination matches the visible context or has no major URL risk." : "",
    };
  }

  function scoreDestination(args) {
    return scoreLink(args);
  }

  function scoreSensitiveAction({ currentUrl, formText, fieldTypes, pageType }) {
    const fields = Array.isArray(fieldTypes) ? fieldTypes.join(" ") : String(fieldTypes || "");
    const text = `${formText || ""} ${fields}`.toLowerCase();
    const signals = [];
    if (/seed phrase|recovery phrase|wallet/.test(text)) {
      signals.push(makeSignal("sensitive-form", "High", 42, "Crypto wallet recovery request", "The form asks for a seed phrase or wallet recovery phrase.", { category: "sensitive", source: "Sensitive action" }));
    } else if (/otp|one[-\s]?time|security code|verification code/.test(text)) {
      signals.push(makeSignal("sensitive-form", "High", 34, "OTP/security code request", "The form asks for a one-time passcode or security code.", { category: "sensitive", source: "Sensitive action" }));
    } else if (/card|cvv|routing|bank|ssn|social security/.test(text)) {
      signals.push(makeSignal("sensitive-form", "High", 32, "Payment or identity data request", "The form asks for payment, bank, or identity data.", { category: "sensitive", source: "Sensitive action" }));
    } else if (/password/.test(text)) {
      signals.push(makeSignal("sensitive-form", "Medium", 18, "Password field", "The form asks for a password.", { category: "sensitive", source: "Sensitive action" }));
    }

    const scamContext = /account suspended|verify immediately|unauthorized login|billing|payment|refund|delivery failed|shipping fee|irs|tax|paypal|bank|wallet|seed phrase/i.test(formText || "");
    if (scamContext) {
      signals.push(makeSignal("action-context", "Medium", 20, "Sensitive action with scam context", "The local form context contains verification, payment, delivery, account threat, or government language.", { category: "context", source: "Sensitive action" }));
    }

    const urlSignals = analyzeUrl(currentUrl, formText);
    const scored = scoreSignals([...signals, ...urlSignals], { url: currentUrl, pageText: formText, pageType: pageType || "form_page" });
    if (isTrusted(currentUrl) && !scamContext && scored.score < 60) {
      scored.score = Math.min(scored.score, 12);
      scored.level = "Low";
      scored.safeReason = "Trusted login or form page with no suspicious local context.";
    }
    return {
      ...scored,
      evidence: scored.signals,
      recommendation: scored.score >= 60 ? "Do not submit this form until you verify the site independently." : "Check the site and form destination before submitting sensitive data.",
    };
  }

  return {
    TRUSTED_DOMAINS,
    BRAND_TARGETS,
    makeSignal,
    normalizeHost,
    getRegistrableDomain,
    isTrusted,
    levelFromScore,
    detectPageType,
    isPassivePageType,
    classifyUrgency,
    hasSensitiveFieldText,
    analyzeUrl,
    analyzePageText,
    analyzeLinkMismatch,
    visibleTextLooksLikeUrlClaim,
    detectBrandImpersonation,
    dedupeSignals,
    scoreSignals,
    scorePage,
    scoreLink,
    scoreDestination,
    scoreSensitiveAction,
    scorePermissionTrap,
    scorePredatoryPopup,
  };
});
