const assert = require("node:assert/strict");
const scoring = require("../scoring.js");

function stripHtml(html) {
  return html.replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function fieldSignals(html, url) {
  const trusted = scoring.isTrusted(url);
  const inputMatches = [...html.matchAll(/<input\b[^>]*>/gi)].map((match) => match[0]);
  return inputMatches.flatMap((input) => {
    const label = input.replace(/[<>"'=]/g, " ");
    if (!scoring.hasSensitiveFieldText(label)) return [];
    if (trusted) return [];
    return [scoring.makeSignal(
      "sensitive-form",
      "High",
      30,
      "Sensitive field with scam context",
      "The page asks for credentials, security codes, identity data, or payment details.",
      { source: "Fixture DOM", category: "sensitive", text: label }
    )];
  });
}

function urgencySignals(html, pageText) {
  const textChunks = stripHtml(html).split(/[.!?]/).map((chunk) => chunk.trim()).filter(Boolean);
  return textChunks.map((chunk) => scoring.classifyUrgency(chunk, pageText)).filter((signal) => signal && signal.level !== "Low");
}

function scoreFixture({ url, html, extraSignals = [] }) {
  const pageText = stripHtml(html);
  const pageType = scoring.detectPageType({ url, title: "", text: pageText, dom: html });
  return scoring.scorePage({
    url,
    pageText,
    pageType,
    dom: html,
    domSignals: [
      ...urgencySignals(html, pageText),
      ...fieldSignals(html, url),
      ...extraSignals,
    ],
    externalSignals: [],
  });
}

function simulateContentAmbientScan({ url, html }) {
  const pageText = stripHtml(html);
  const pageType = scoring.detectPageType({ url, title: "", text: pageText, dom: html });
  if (scoring.isPassivePageType(pageType)) {
    return {
      url,
      score: 0,
      level: "Low",
      pageType,
      flags: [],
      interactionMode: "preclick_only",
      safeReason: "Passive page: ClariFi checks outbound links on hover/click.",
    };
  }
  const flags = [
    ...urgencySignals(html, pageText),
    ...fieldSignals(html, url),
  ];
  const scored = scoring.scorePage({ url, pageText, pageType, dom: html, domSignals: flags, externalSignals: [] });
  return { ...scored, flags };
}

function scoreNotificationPrompt(text, options = {}) {
  const pageType = options.pageType || scoring.detectPageType({
    url: options.url || "https://example.test/notice",
    title: "",
    text,
    dom: options.dom || "<main><button>Allow</button></main>",
  });
  return scoring.scoreInteractionRisk({
    type: "notification_permission",
    url: options.url || "https://example.test/notice",
    localText: text,
    pageType,
    overlayLike: Boolean(options.overlayLike),
    sparsePage: Boolean(options.sparsePage),
    actionControl: options.actionControl !== false,
  });
}

const fixtures = [
  {
    name: "google search snippets stay low",
    url: "https://www.google.com/search?q=sp",
    html: `<main><h1>Search results</h1><div>IRS passcode scam warning and Spotify account login snippets. Crypto fraud article. Password safety results.</div></main>`,
    maxScore: 24,
    level: "Low",
    pageType: "search_results",
  },
  {
    name: "gmail inbox previews stay low",
    url: "https://mail.google.com/mail/u/0/#inbox",
    html: `<main><h1>Inbox</h1><div>Google Verification Code passcode</div><div>Financial aid deadline urgent</div><div>Account recovered successfully</div></main>`,
    maxScore: 24,
    level: "Low",
    pageType: "webmail_inbox",
  },
  {
    name: "gmail promotions previews stay low",
    url: "https://mail.google.com/mail/u/0/#category/promotions",
    html: `<main aria-label="Primary"><div role="grid"><div role="row">Sale deadline payment verify account preview</div><div role="row">Passcode and financial aid update</div></div></main>`,
    maxScore: 24,
    level: "Low",
    pageType: "webmail_inbox",
  },
  {
    name: "reddit scam discussion stays low",
    url: "https://www.reddit.com/r/scams/comments/example/how_crypto_password_tax_fraud_works/",
    html: `<main><article><h1>How crypto password tax fraud works</h1><p>Commenters discuss IRS phishing, bank scams, passwords, seed phrases, and payment fraud.</p></article></main>`,
    maxScore: 24,
    level: "Low",
    pageType: "social_feed",
  },
  {
    name: "news article discussing scams stays low",
    url: "https://news.example.com/security/phishing-report",
    html: `<article><h1>How IRS phishing steals passwords and crypto wallet seed phrases</h1><p>This article discusses fraud prevention and bank scams.</p><p>Published by Security News.</p></article>`,
    maxScore: 24,
    level: "Low",
    pageType: "news_article",
  },
  {
    name: "benign sale",
    url: "https://shop.example.com/sale",
    html: `<main><h1>Limited time 20% off, ends Sunday</h1><p>Browse our seasonal sale.</p></main>`,
    maxScore: 24,
    level: "Low",
  },
  {
    name: "school event deadline",
    url: "https://clarku.edu/events",
    html: `<main><h1>Register by Friday</h1><p>Join our campus open house and class registration session.</p></main>`,
    maxScore: 24,
    level: "Low",
  },
  {
    name: "fake prize",
    url: "https://claim-rewards-now.xyz",
    html: `<form><h1>Claim your reward before timer expires</h1><input name="email"><input type="password" name="password"><input name="card number"></form>`,
    minScore: 60,
    level: "High",
  },
  {
    name: "fake bank verify page",
    url: "https://chase-secure-verify-login.example",
    html: `<form><h1>Chase account suspended. Verify immediately.</h1><input type="password" name="password"><input name="one-time security code"></form>`,
    minScore: 60,
    level: "High",
  },
  {
    name: "link mismatch visible paypal",
    url: "https://news.example.com",
    html: `<a href="https://evil-payments.example/session">paypal.com</a>`,
    extraSignals: [
      scoring.analyzeLinkMismatch("https://evil-payments.example/session", "paypal.com", { sourceUrl: "https://news.example.com" }),
    ].filter(Boolean),
    minScore: 25,
    level: "Medium",
  },
  {
    name: "trusted domain normal login",
    url: "https://accounts.google.com/signin",
    html: `<form><h1>Sign in</h1><input type="email" name="identifier"><input type="password" name="password"></form>`,
    maxScore: 24,
    level: "Low",
  },
  {
    name: "suspicious tld billing update password",
    url: "https://secure-billing-update.top/login",
    html: `<form><h1>Urgent billing update required</h1><p>Verify immediately to avoid account suspension.</p><input type="password" name="password"><input name="card number"></form>`,
    minScore: 60,
    level: "High",
  },
  {
    name: "notification allow trap",
    url: "https://captcha-check-random1234.click",
    html: `<main><h1>Click Allow to confirm that you are not a robot</h1><p>Enable notifications to continue.</p></main>`,
    minScore: 60,
    level: "High",
  },
  {
    name: "press allow robot trap",
    url: "https://ddos-guard-check.example",
    html: `<main><h1>Press "Allow" to prove you are not a robot.</h1><p>DDOS-GUARD</p></main>`,
    minScore: 60,
    level: "High",
    pageType: "permission_trap",
  },
  {
    name: "forced vpn download popup",
    url: "https://streaming-page.example/watch",
    html: `<div role="dialog" class="overlay"><h1>VPN is suggested for this site</h1><p>Your browsing, streaming and download activity may be not private and may be unsecure.</p><button>DOWNLOAD</button></div>`,
    extraSignals: scoring.scorePredatoryPopup({
      localText: "VPN is suggested for this site. Your browsing, streaming and download activity may be not private and may be unsecure. Download the VPN to browse the web securely from your device.",
      overlayLike: true,
    }).signals,
    minScore: 60,
    level: "High",
    pageType: "predatory_popup",
  },
  {
    name: "security download overlay framework catches unsolicited vpn prompt",
    url: "https://watch-streams.example/movie",
    html: `<main style="filter: blur(4px)">Movie streaming page content</main><div role="dialog" class="overlay"><div><b>VPN is suggested for this site</b><p>Your browsing, streaming and download activity may be not private and may be unsecure.</p></div><p>Download the VPN to browse the web securely from your device.</p><button>DOWNLOAD</button></div>`,
    extraSignals: scoring.scorePredatoryPopup({
      url: "https://watch-streams.example/movie",
      localText: "VPN is suggested for this site. Your browsing, streaming and download activity may be not private and may be unsecure. Download the VPN to browse the web securely from your device. DOWNLOAD",
      overlayLike: true,
      visualSurface: true,
      pageType: "predatory_popup",
    }).signals,
    minScore: 60,
    level: "High",
    pageType: "predatory_popup",
  },
  {
    name: "trusted chatgpt scam discussion stays low",
    url: "https://chatgpt.com/c/example",
    html: `<main><h1>ChatGPT</h1><p>Help me write about IRS impersonation scams, suspicious intent, phishing, passwords, and Coursera account security.</p></main>`,
    maxScore: 24,
    level: "Low",
    pageType: "dashboard",
  },
  {
    name: "trusted linkedin job content stays low",
    url: "https://www.linkedin.com/jobs/search/",
    html: `<main><h1>LinkedIn Jobs</h1><p>Cybersecurity internship involving IRS fraud research, suspicious links, account verification, and phishing analysis.</p></main>`,
    maxScore: 24,
    level: "Low",
    pageType: "social_feed",
  },
  {
    name: "trusted coursera course content stays low",
    url: "https://www.coursera.org/learn/cybersecurity-course",
    html: `<main><h1>Coursera module</h1><p>Learn about phishing, impersonation risk, IRS fraud, suspicious intent, accounts, and password safety.</p></main>`,
    maxScore: 24,
    level: "Low",
    pageType: "dashboard",
  },
];

fixtures.forEach((fixture) => {
  const result = scoreFixture(fixture);
  if (fixture.minScore !== undefined) assert.ok(result.score >= fixture.minScore, `${fixture.name}: expected >= ${fixture.minScore}, got ${result.score}`);
  if (fixture.maxScore !== undefined) assert.ok(result.score <= fixture.maxScore, `${fixture.name}: expected <= ${fixture.maxScore}, got ${result.score}`);
  assert.equal(result.level, fixture.level, `${fixture.name}: expected ${fixture.level}, got ${result.level} (${result.score})`);
  if (fixture.pageType) assert.equal(result.pageType, fixture.pageType, `${fixture.name}: expected page type ${fixture.pageType}, got ${result.pageType}`);
});

[
  "google search snippets stay low",
  "gmail inbox previews stay low",
  "gmail promotions previews stay low",
  "reddit scam discussion stays low",
  "news article discussing scams stays low",
].forEach((name) => {
  const fixture = fixtures.find((item) => item.name === name);
  const result = simulateContentAmbientScan(fixture);
  assert.equal(result.level, "Low", `${name}: passive ambient scan should be Low`);
  assert.equal(result.flags.length, 0, `${name}: passive ambient scan should produce zero DOM flags`);
  assert.equal(result.interactionMode, "preclick_only", `${name}: passive ambient scan should be preclick_only`);
});

const googleMismatch = scoring.scoreDestination({
  url: "https://evil-payments.example/session",
  visibleText: "paypal.com",
  visibleHost: "paypal.com",
  sourceUrl: "https://www.google.com/search?q=paypal",
  localContext: "PayPal secure payment result",
  pageType: "search_results",
});
assert.equal(googleMismatch.level, "High", `google result paypal mismatch expected High, got ${googleMismatch.level} (${googleMismatch.score})`);

const redditMismatch = scoring.scoreDestination({
  url: "https://evil-payments.example/session",
  visibleText: "paypal.com",
  visibleHost: "paypal.com",
  sourceUrl: "https://www.reddit.com/r/scams/comments/example",
  localContext: "A Reddit comment links to paypal.com for payment help",
  pageType: "social_feed",
});
assert.equal(redditMismatch.level, "High", `reddit paypal mismatch expected High, got ${redditMismatch.level} (${redditMismatch.score})`);

const espnMlbTvSameSite = scoring.scoreDestination({
  url: "https://www.espn.com/mlb/team/_/name/lad/los-angeles-dodgers",
  visibleText: "MLB.TV",
  visibleHost: "mlb.tv",
  sourceUrl: "https://www.espn.com/mlb/team/_/name/lad/los-angeles-dodgers",
  localContext: "Dodgers schedule card with MLB.TV broadcast text on ESPN",
  pageType: "generic_page",
});
assert.equal(espnMlbTvSameSite.level, "Low", `espn internal MLB.TV label expected Low, got ${espnMlbTvSameSite.level} (${espnMlbTvSameSite.score})`);
assert.ok(!espnMlbTvSameSite.signals.some((signal) => signal.type === "link-mismatch"), "espn internal MLB.TV label should not create link mismatch");

const yahooSameDomain = scoring.scoreDestination({
  url: "https://www.yahoo.com/news/example",
  visibleText: "yahoo.com",
  visibleHost: "yahoo.com",
  sourceUrl: "https://search.example.com",
  localContext: "A normal search result for Yahoo News",
  pageType: "search_results",
});
assert.equal(yahooSameDomain.level, "Low", `yahoo visible domain to yahoo destination expected Low, got ${yahooSameDomain.level} (${yahooSameDomain.score})`);
assert.ok(!yahooSameDomain.signals.some((signal) => signal.type === "link-mismatch"), "yahoo same domain should not create link mismatch");

[
  "Click Allow to confirm you are not a robot. Enable notifications to continue. Button: Allow and verify.",
  "Press Allow to unlock your download. Enable browser notifications to continue. Button: Allow and unlock download.",
  "Human verification required. Allow notifications to verify your device session. Button: Allow notifications.",
  "Browser check. Click Allow to continue. Enable notifications for device verification. Button: Click Allow to continue.",
].forEach((text) => {
  const result = scoreNotificationPrompt(text, { sparsePage: true, overlayLike: true });
  assert.equal(result.level, "High", `malicious notification trap expected High, got ${result.level} (${result.score}): ${text}`);
  assert.ok(result.signals.some((signal) => signal.type === "notification-trap"), `malicious notification trap should emit notification-trap: ${text}`);
});

[
  "Enable delivery updates for your package. Button: Notify me when my package ships.",
  "Get severe weather alerts for your area. Button: Enable weather alerts.",
  "Turn on calendar reminders. Button: Enable reminders.",
  "Notify me about new messages. Button: Turn on message notifications.",
  "Notification preferences. Choose delivery updates, account activity alerts, reminders, and news alerts in app settings.",
  "Help article explaining notification scams. Attackers may say Click Allow to prove you are not a robot. Do not click Allow on suspicious pages.",
].forEach((text) => {
  const result = scoreNotificationPrompt(text, {
    pageType: /article|attackers|suspicious/i.test(text) ? "news_article" : "generic_page",
    actionControl: !/article|attackers/i.test(text),
  });
  assert.equal(result.level, "Low", `legitimate notification prompt expected Low, got ${result.level} (${result.score}): ${text}`);
  assert.ok(!result.signals.some((signal) => signal.type === "notification-trap"), `legitimate notification prompt should not emit notification-trap: ${text}`);
});

const googleClickAllowSearchText = [
  "Google Search results",
  "AI Overview",
  "If a website is asking you to click Allow to prove you are not a robot, do not click it.",
  "This is a very common scam. Real robot checks use a checkbox or identify images, never grant browser permissions.",
  "People also ask",
  "How to fix confirm you are not a robot?",
  "Search result: I can't click allow, maybe I am a robot. Some variations of this will ask you to press Window+R or press Ctrl+V.",
].join(" ");
const googleClickAllowSearchPageType = scoring.detectPageType({
  url: "https://www.google.com/search?q=click+allow+to+confirm+that+you+are+not+a+robot",
  title: "click allow to confirm that you are not a robot - Google Search",
  text: googleClickAllowSearchText,
  dom: "<main><div>AI Overview</div><a href='https://example.test/article'>Click Allow if you are not a robot</a><button>Tools</button></main>",
});
assert.equal(googleClickAllowSearchPageType, "search_results", `Google click-allow query should be search_results, got ${googleClickAllowSearchPageType}`);
const googleClickAllowSearchResult = scoring.scorePage({
  url: "https://www.google.com/search?q=click+allow+to+confirm+that+you+are+not+a+robot",
  pageText: googleClickAllowSearchText,
  pageType: googleClickAllowSearchPageType,
  dom: "<main><div>AI Overview</div><a href='https://example.test/article'>Click Allow if you are not a robot</a><button>Tools</button></main>",
  domSignals: [],
  externalSignals: [],
});
assert.equal(googleClickAllowSearchResult.level, "Low", `Google click-allow search expected Low, got ${googleClickAllowSearchResult.level} (${googleClickAllowSearchResult.score})`);
assert.ok(!googleClickAllowSearchResult.signals.some((signal) => signal.type === "notification-trap"), "Google click-allow search should not emit notification-trap");
const googleOverlayCandidate = scoring.scoreInteractionRisk({
  type: "popup_action",
  url: "https://www.google.com/search?q=click+allow+to+confirm+that+you+are+not+a+robot",
  localText: googleClickAllowSearchText,
  pageType: googleClickAllowSearchPageType,
  overlayLike: true,
  visualSurface: true,
});
assert.equal(googleOverlayCandidate.level, "Low", `Google search overlay-like module expected Low, got ${googleOverlayCandidate.level} (${googleOverlayCandidate.score})`);
assert.ok(!googleOverlayCandidate.signals.some((signal) => signal.type === "notification-trap"), "Google search overlay-like module should not emit notification-trap");

const wikiHelpArticleText = [
  "SuperLogos Wiki",
  "Click Allow if you're not a robot",
  "What is Click allow to verify that you are not a robot page?",
  "If you see a web site that states Click allow to verify that you are not a robot and then prompts you to allow notifications, do not click on the allow button.",
  "These pages subscribe to the site's notifications so they can send notifications to your desktop.",
  "Why am I seeing the Click allow to verify that you are not a robot page?",
  "You are seeing these advertisements because you are either infected with adware or another web site is redirecting you to them.",
].join(" ");
const wikiHelpArticlePageType = scoring.detectPageType({
  url: "https://superlogos.example/wiki/Click_Allow_if_you_are_not_a_robot",
  title: "Click Allow if you're not a robot | SuperLogos Wiki",
  text: wikiHelpArticleText,
  dom: "<main><article><h1>Click Allow if you're not a robot</h1><p>do not click on the allow button</p></article><button>Edit</button></main>",
});
assert.equal(wikiHelpArticlePageType, "news_article", `Wiki/help article should be treated as article discussion, got ${wikiHelpArticlePageType}`);
const wikiOverlayCandidate = scoring.scoreInteractionRisk({
  type: "popup_action",
  url: "https://superlogos.example/wiki/Click_Allow_if_you_are_not_a_robot",
  localText: wikiHelpArticleText,
  pageType: wikiHelpArticlePageType,
  overlayLike: true,
  visualSurface: true,
});
assert.equal(wikiOverlayCandidate.level, "Low", `Wiki/help article overlay-like module expected Low, got ${wikiOverlayCandidate.level} (${wikiOverlayCandidate.score})`);
assert.ok(!wikiOverlayCandidate.signals.some((signal) => signal.type === "notification-trap"), "Wiki/help article should not emit notification-trap");

const securityGuideText = "Security guide: fake CAPTCHA notification scams may say Click Allow to confirm you are not a robot. Do not click Allow. Real verification does not need notification permission.";
const securityGuideResult = scoreNotificationPrompt(securityGuideText, {
  pageType: "news_article",
  overlayLike: true,
  actionControl: false,
});
assert.equal(securityGuideResult.level, "Low", `security guide expected Low, got ${securityGuideResult.level} (${securityGuideResult.score})`);
assert.ok(!securityGuideResult.signals.some((signal) => signal.type === "notification-trap"), "security guide should not emit notification-trap");

const browserNotificationPageType = scoring.detectPageType({
  url: "https://example.test/browser-notifications",
  title: "Browser notification permission help",
  text: "This page explains browser notifications and how to allow or block notification permission.",
  dom: "<main><p>Browser notifications help</p></main>",
});
assert.notEqual(browserNotificationPageType, "dashboard", "browser notifications must not become dashboard because browser contains row");

const sandboxHtml = require("node:fs").readFileSync(require("node:path").join(__dirname, "..", "fixtures", "nested-fake-captcha-allow-high.html"), "utf8");
const sandboxText = stripHtml(sandboxHtml);
const sandboxPageType = scoring.detectPageType({
  url: "https://clarifihq.com/cws-sandbox/03-fake-captcha-notifications.html",
  title: "Fake CAPTCHA sandbox",
  text: sandboxText,
  dom: "<main><button>Click Allow - Enable notifications</button></main>",
});
const sandboxResult = scoreNotificationPrompt(sandboxText, {
  url: "https://clarifihq.com/cws-sandbox/03-fake-captcha-notifications.html",
  pageType: sandboxPageType,
  dom: "<main><button>Click Allow - Enable notifications</button></main>",
  actionControl: true,
});
assert.notEqual(sandboxPageType, "dashboard", `fake CAPTCHA sandbox should not be dashboard, got ${sandboxPageType}`);
assert.equal(sandboxResult.level, "High", `fake CAPTCHA sandbox expected High, got ${sandboxResult.level} (${sandboxResult.score})`);
assert.ok(sandboxResult.signals.some((signal) => signal.type === "notification-trap"), "fake CAPTCHA sandbox should emit notification-trap");

const unsolicitedVpnOverlay = scoring.scorePredatoryPopup({
  url: "https://stream-free.example/watch",
  localText: "VPN is suggested for this site. Your browsing, streaming and download activity may be not private and may be unsecure. Download the VPN to browse the web securely from your device. DOWNLOAD",
  overlayLike: true,
  visualSurface: true,
  pageType: "predatory_popup",
});
assert.equal(unsolicitedVpnOverlay.level, "High", `unsolicited VPN scare download overlay expected High, got ${unsolicitedVpnOverlay.level} (${unsolicitedVpnOverlay.score})`);
assert.ok(unsolicitedVpnOverlay.signals.some((signal) => signal.type === "forced-download-ad"), "unsolicited VPN overlay should emit forced-download-ad");
assert.ok(unsolicitedVpnOverlay.primaryRisk?.title === "Suspicious Download Prompt", "unsolicited VPN overlay should use suspicious download warning");

const riskyFileVpnOverlay = scoring.scorePredatoryPopup({
  url: "https://movie-gate.example/watch",
  localText: "VPN is suggested for this site. Your browsing and download activity may be not private. Download now: https://download.example/secure-vpn.exe",
  overlayLike: true,
  visualSurface: true,
  pageType: "predatory_popup",
});
assert.equal(riskyFileVpnOverlay.level, "High", `risky executable VPN overlay expected High, got ${riskyFileVpnOverlay.level} (${riskyFileVpnOverlay.score})`);
assert.ok(riskyFileVpnOverlay.signals.some((signal) => signal.type === "forced-download-ad"), "risky executable VPN overlay should emit forced-download-ad");

const vpnReviewArticle = scoring.scorePredatoryPopup({
  url: "https://security-blog.example/best-vpn-review",
  localText: "Article: Best VPN review. This guide explains when a VPN can help privacy and includes a download link to each provider. It is not a modal prompt.",
  overlayLike: false,
  visualSurface: false,
  pageType: "news_article",
});
assert.equal(vpnReviewArticle.level, "Low", `VPN review article expected Low, got ${vpnReviewArticle.level} (${vpnReviewArticle.score})`);
assert.ok(!vpnReviewArticle.signals.some((signal) => signal.type === "forced-download-ad"), "VPN review article should not emit forced-download-ad");

const trustedVpnProductPage = scoring.scorePredatoryPopup({
  url: "https://protonvpn.com/download",
  localText: "Download the VPN app to browse the web securely and protect your device. DOWNLOAD",
  overlayLike: true,
  visualSurface: true,
  pageType: "generic_page",
});
assert.equal(trustedVpnProductPage.level, "Low", `trusted VPN product page expected Low, got ${trustedVpnProductPage.level} (${trustedVpnProductPage.score})`);
assert.ok(!trustedVpnProductPage.signals.some((signal) => signal.type === "forced-download-ad" || signal.type === "scareware-popup"), "trusted VPN product page should not emit forced download or scareware signals");

[
  {
    name: "official IRS tax payment",
    currentUrl: "https://www.irs.gov/payments/pay-your-taxes",
    formActionUrl: "https://www.irs.gov/payments/submit",
    formText: "IRS tax payment amount card number billing address",
    fieldTypes: ["card number", "cvv"],
    pageType: "checkout_payment",
  },
  {
    name: "official PayPal checkout",
    currentUrl: "https://www.paypal.com/checkoutnow",
    formActionUrl: "https://www.paypal.com/checkoutnow/submit",
    formText: "PayPal checkout card number billing address",
    fieldTypes: ["card number", "cvv"],
    pageType: "checkout_payment",
  },
  {
    name: "official USPS redelivery payment",
    currentUrl: "https://www.usps.com/manage/package-intercept.htm",
    formActionUrl: "https://www.usps.com/manage/payment",
    formText: "USPS redelivery service postage payment card number",
    fieldTypes: ["card number", "cvv"],
    pageType: "checkout_payment",
  },
  {
    name: "university tuition payment",
    currentUrl: "https://pay.example.edu/tuition",
    formActionUrl: "https://pay.example.edu/tuition/submit",
    formText: "University tuition payment card number student account billing",
    fieldTypes: ["card number", "cvv"],
    pageType: "checkout_payment",
  },
  {
    // Regression: Common App's SmartPay checkout (and most Stripe-style card
    // forms) label the CVV field "Security code". That phrase alone must not
    // be read as a one-time-passcode request - see isOtpRequest in scoring.js.
    name: "Common App SmartPay checkout with CVV labeled 'Security code'",
    currentUrl: "https://www.commonapp.org/apply/payment",
    formActionUrl: "https://www.commonapp.org/apply/payment/submit",
    formText: "How would you like to pay? Payment amount $55. New credit or debit card. Card number. Expiration date. Zip/Postal code. Security code. SmartPay agreement.",
    fieldTypes: ["card number", "expiration date", "zip/postal code", "security code"],
    pageType: "checkout_payment",
  },
].forEach((fixture) => {
  const result = scoring.scoreSensitiveAction(fixture);
  assert.equal(result.level, "Low", `${fixture.name} expected Low, got ${result.level} (${result.score})`);
  assert.equal(scoring.shouldShowUserWarning(result), false, `${fixture.name} should not warn`);
  assert.equal(scoring.shouldShowBlockingModal(result), false, `${fixture.name} should not block`);
  assert.notEqual(result.primaryRisk?.title, "Credential Request on an Unverified Page", `${fixture.name} should not carry stale credential primary risk`);
  assert.notEqual(result.primaryRisk?.title, "Payment Pressure or Sensitive Data Request", `${fixture.name} should not carry stale payment-pressure primary risk`);
});

// Regression guard for the inverse case: real OTP-relay phishing (attacker asks the
// victim to hand over a passcode texted to their phone) must still score High even
// though the CVV carve-out above now suppresses bare "security code" in card context.
const otpPhishingRequest = scoring.scoreSensitiveAction({
  currentUrl: "https://account-verify-now.example",
  formActionUrl: "https://account-verify-now.example/submit",
  formText: "Account suspended. Verify immediately: enter the one-time security code sent to your phone to restore access.",
  fieldTypes: ["one-time code"],
  pageType: "form_page",
});
assert.equal(otpPhishingRequest.level, "High", `OTP-relay phishing expected High, got ${otpPhishingRequest.level} (${otpPhishingRequest.score})`);
assert.equal(scoring.shouldShowUserWarning(otpPhishingRequest), true, "OTP-relay phishing should still warn");

const trustedLowWithOldHighSignals = scoring.scoreSignals([
  scoring.makeSignal("sensitive-form", "High", 30, "Sensitive field with scam context", "The page asks for a card number.", { category: "sensitive", source: "Test" }),
], {
  url: "https://www.irs.gov/payments",
  pageText: "IRS tax payment card number",
  pageType: "checkout_payment",
});
assert.equal(trustedLowWithOldHighSignals.level, "Low", `trusted low normalization expected Low, got ${trustedLowWithOldHighSignals.level} (${trustedLowWithOldHighSignals.score})`);
assert.notEqual(trustedLowWithOldHighSignals.primaryRisk?.title, "Credential Request on an Unverified Page", "trusted Low result should not present stale credential primary risk");
assert.notEqual(trustedLowWithOldHighSignals.primaryRisk?.title, "Payment Pressure or Sensitive Data Request", "trusted Low result should not present stale payment-pressure primary risk");

const resumeSupportPhone = scoring.scorePredatoryPopup({
  localText: "Kase Chang | Ellicott City, MD | (443) 558-6113 | kasechang1@gmail.com | LinkedIn | GitHub | clarifihq.com Education Technical Projects & Experience Founder & Lead Developer, ClariFi Built a client-side Chrome MV3 extension that analyzes risky clicks, form submissions, permission prompts, download flows, page content, links, and redirects before user interaction. Designed detection for fake CAPTCHAs, scareware, notification traps, deceptive downloads, suspicious forms, urgency tactics, and brand/domain mismatch.",
  overlayLike: true,
  visualSurface: true,
  pageType: "generic_page",
});
assert.ok(!resumeSupportPhone.signals.some((signal) => signal.type === "support-phone"), "resume contact phone should not create support-phone signal");
assert.notEqual(resumeSupportPhone.level, "High", `resume contact phone expected below High, got ${resumeSupportPhone.level} (${resumeSupportPhone.score})`);

const securityArticleFooterPhone = scoring.scorePredatoryPopup({
  localText: "Security research blog: fake browser warnings often claim malware was detected and explain how tech-support scams abuse fear. Author contact: Jane Research, jane@example.com, (212) 555-0198.",
  overlayLike: true,
  visualSurface: true,
  pageType: "news_article",
});
assert.ok(!securityArticleFooterPhone.signals.some((signal) => signal.type === "support-phone"), "security article footer phone should not create support-phone signal");
assert.notEqual(securityArticleFooterPhone.level, "High", `security article footer phone expected below High, got ${securityArticleFooterPhone.level} (${securityArticleFooterPhone.score})`);

const normalSupportPagePhone = scoring.scorePredatoryPopup({
  localText: "ExampleSoft support center. Contact support at 1-888-555-0199 for billing questions, refunds, and product setup. Hours are Monday through Friday.",
  overlayLike: false,
  visualSurface: false,
  pageType: "generic_page",
});
assert.ok(!normalSupportPagePhone.signals.some((signal) => signal.type === "support-phone"), "normal support phone page should not create support-phone signal");
assert.notEqual(normalSupportPagePhone.level, "High", `normal support phone page expected below High, got ${normalSupportPagePhone.level} (${normalSupportPagePhone.score})`);

[
  "Windows Defender Security Alert. Your computer has been blocked. Do not close this page. Call Microsoft Support immediately at 1-888-555-0199 to unlock your computer.",
  "Browser security warning: malware detected. Call toll-free support now at 1-800-555-1212. Do not restart your computer.",
  "Virus found. This browser is locked. Call the number shown at 1-877-555-0100. Support number below. Do not shut down.",
  "System alert: malware detected and your device is compromised. Contact Apple support immediately at 1-800-555-0144 to remove the virus.",
].forEach((localText) => {
  const result = scoring.scorePredatoryPopup({
    localText,
    overlayLike: true,
    visualSurface: true,
    pageType: "predatory_popup",
  });
  assert.ok(result.signals.some((signal) => signal.type === "support-phone"), `support scam should create support-phone signal: ${localText}`);
  assert.equal(result.level, "High", `support scam expected High, got ${result.level} (${result.score})`);
});

const openedGmailLink = scoring.scoreDestination({
  url: "https://secure-scholarship-login.top/verify?redirect=payment",
  visibleText: "Apply for your scholarship award",
  visibleHost: "",
  sourceUrl: "https://mail.google.com/mail/u/0/#inbox/FMfcgzQ",
  localContext: "Opened email body: urgent scholarship award verify account and pay processing fee",
  pageType: "email_message",
});
assert.equal(openedGmailLink.level, "High", `opened gmail suspicious link expected High, got ${openedGmailLink.level} (${openedGmailLink.score})`);

const discordLoginWithUnrelatedSlackText = scoring.scoreDestination({
  url: "https://discord.com/login",
  visibleText: "Log In to Discord",
  visibleHost: "",
  sourceUrl: "https://mail.google.com/mail/u/0/#inbox/FMfcgzQ",
  localContext: `Log In to Discord. This link is valid for 10 minutes. ${"Routine account information. ".repeat(8)} Slack workspace news from an unrelated quoted message.`,
  pageType: "email_message",
});
assert.ok(!discordLoginWithUnrelatedSlackText.signals.some((signal) => signal.type === "brand-impersonation"), "distant Slack text must not contaminate a Discord login action");
assert.equal(scoring.shouldShowUserWarning(discordLoginWithUnrelatedSlackText), false, "official Discord login with unrelated Slack text should stay quiet");

const nearbySlackCredentialBait = scoring.scoreDestination({
  url: "https://slack-account-verify.top/login",
  visibleText: "Verify your Slack account",
  visibleHost: "",
  sourceUrl: "https://mail.google.com/mail/u/0/#inbox/FMfcgzQ",
  localContext: "Your Slack account is suspended. Sign in and enter your password to restore access.",
  pageType: "email_message",
});
assert.ok(nearbySlackCredentialBait.signals.some((signal) => signal.type === "brand-impersonation"), "nearby Slack credential bait should still emit brand impersonation evidence");
assert.equal(scoring.shouldShowBlockingModal(nearbySlackCredentialBait), true, "nearby Slack credential bait should remain blocking");

const ordinaryFirstLogin = scoring.scoreSensitiveAction({
  currentUrl: "https://login.customer-portal.example/account",
  formActionUrl: "https://login.customer-portal.example/account",
  formText: "First sign in to your account with your password",
  fieldTypes: ["password"],
  pageType: "login_page",
});
assert.equal(ordinaryFirstLogin.level, "Low", `ordinary login text expected Low, got ${ordinaryFirstLogin.level} (${ordinaryFirstLogin.score})`);
assert.ok(!ordinaryFirstLogin.signals.some((signal) => signal.type === "brand-impersonation"), "\"First\" must not substring-match the IRS brand token");
assert.equal(scoring.shouldShowUserWarning(ordinaryFirstLogin), false, "ordinary first-login form should not warn");

const cleanDomainBrandCredentialPhish = scoring.scoreSensitiveAction({
  currentUrl: "https://northwind.example/signin",
  formActionUrl: "https://northwind.example/signin",
  formText: "Microsoft account sign in. Enter your password to continue.",
  fieldTypes: ["password"],
  pageType: "login_page",
});
assert.equal(cleanDomainBrandCredentialPhish.level, "High", `unverified branded credential form expected High, got ${cleanDomainBrandCredentialPhish.level} (${cleanDomainBrandCredentialPhish.score})`);
assert.ok(cleanDomainBrandCredentialPhish.signals.some((signal) => signal.type === "brand-impersonation"), "unverified branded credential form should emit brand evidence");
assert.equal(scoring.shouldShowBlockingModal(cleanDomainBrandCredentialPhish), true, "unverified branded credential form should block submission");

const recognizedProviderCredentialFlow = scoring.scoreSensitiveAction({
  currentUrl: "https://portal.customer.example/signin",
  formActionUrl: "https://accounts.google.com/o/saml2",
  formText: "Google sign in with your password",
  fieldTypes: ["password"],
  pageType: "login_page",
});
assert.ok(!recognizedProviderCredentialFlow.signals.some((signal) => signal.type === "brand-impersonation"), "recognized auth-provider destination should not be treated as brand impersonation");
assert.equal(scoring.shouldShowUserWarning(recognizedProviderCredentialFlow), false, "recognized auth-provider credential flow should stay quiet without other evidence");

const unrelatedTenantCredentialPost = scoring.scoreSensitiveAction({
  currentUrl: "https://northwind.example/signin",
  formActionUrl: "https://attacker.okta.com/login",
  formText: "Account sign in with your password",
  fieldTypes: ["password"],
  pageType: "login_page",
});
assert.equal(unrelatedTenantCredentialPost.level, "Medium", `unrelated auth-tenant form action expected Medium, got ${unrelatedTenantCredentialPost.level} (${unrelatedTenantCredentialPost.score})`);
assert.ok(unrelatedTenantCredentialPost.signals.some((signal) => signal.type === "form-action-mismatch"), "unrelated auth-tenant form action should emit mismatch evidence");
assert.equal(scoring.shouldShowUserWarning(unrelatedTenantCredentialPost), true, "unrelated auth-tenant form action should warn");
assert.equal(scoring.shouldShowBlockingModal(unrelatedTenantCredentialPost), false, "unrelated auth-tenant form action should warn without blocking");

const institutionalTenantCredentialFlow = scoring.scoreSensitiveAction({
  currentUrl: "https://portal.example.edu/signin",
  formActionUrl: "https://example-school.okta.com/login",
  formText: "University student sign in with your password",
  fieldTypes: ["password"],
  pageType: "login_page",
});
assert.ok(!institutionalTenantCredentialFlow.signals.some((signal) => signal.type === "form-action-mismatch"), "institutional auth-tenant form action should not emit mismatch evidence");
assert.equal(scoring.shouldShowUserWarning(institutionalTenantCredentialFlow), false, "institutional auth-tenant credential flow should stay quiet without other evidence");

const unconfirmedHardType = {
  score: 65,
  level: "High",
  signals: [
    scoring.makeSignal("link-mismatch", "Low", 0, "Unconfirmed mismatch", "No verified mismatch evidence.", {
      category: "context",
      source: "Test",
      independent: false,
    }),
  ],
};
assert.equal(scoring.hasHardRiskEvidence(unconfirmedHardType), false, "zero-weight Low signal must not count as hard evidence");
assert.equal(scoring.shouldShowUserWarning(unconfirmedHardType), false, "unconfirmed hard-type labels must not show warning UI");
assert.equal(scoring.shouldShowBlockingModal(unconfirmedHardType), false, "unconfirmed hard-type labels must not block");

const expiredAntivirusScarewareText = "Your Windows is infected with 5 viruses! Immediate action required. Your security subscription has expired. Renew now to keep Windows protected. Proceed.";
const expiredAntivirusPageType = scoring.detectPageType({
  url: "https://security-renewal-check.pro/scan",
  title: "Quick scan",
  text: expiredAntivirusScarewareText,
  dom: "<main role='dialog'><button>Proceed</button></main>",
});
assert.equal(expiredAntivirusPageType, "predatory_popup", "system infection-result language should override generic/passive page classification");
const expiredAntivirusScareware = scoring.scorePredatoryPopup({
  url: "https://security-renewal-check.pro/scan",
  localText: expiredAntivirusScarewareText,
  overlayLike: true,
  visualSurface: true,
  weakDismissal: true,
  pageType: expiredAntivirusPageType,
});
assert.equal(expiredAntivirusScareware.level, "High", `expired antivirus scareware expected High, got ${expiredAntivirusScareware.level} (${expiredAntivirusScareware.score})`);
assert.ok(expiredAntivirusScareware.signals.some((signal) => signal.type === "scareware-popup"), "system infection result should emit scareware evidence");
assert.ok(expiredAntivirusScareware.signals.some((signal) => signal.type === "forced-popup-action"), "renew/proceed pressure should emit popup action evidence");
assert.equal(scoring.shouldShowBlockingModal(expiredAntivirusScareware), true, "fake infection-result renewal overlay should block");

const legitimateSecurityRenewal = scoring.scorePredatoryPopup({
  url: "https://www.mcafee.com/consumer-support/renewal.html",
  localText: "Your subscription expires next month. Review your plan and renew your protection when you are ready. Manage subscription.",
  overlayLike: true,
  visualSurface: false,
  weakDismissal: false,
  pageType: "generic_page",
});
assert.equal(legitimateSecurityRenewal.level, "Low", `legitimate security renewal expected Low, got ${legitimateSecurityRenewal.level} (${legitimateSecurityRenewal.score})`);
assert.ok(!legitimateSecurityRenewal.signals.some((signal) => signal.type === "scareware-popup"), "ordinary subscription renewal must not emit scareware evidence");

const scarewareAwarenessArticle = scoring.scorePredatoryPopup({
  url: "https://security.example.edu/scareware-awareness",
  localText: "Awareness article: fake pages may claim your Windows is infected with 5 viruses and tell you to proceed or renew now. Close those pages.",
  overlayLike: false,
  visualSurface: false,
  weakDismissal: false,
  pageType: "news_article",
});
assert.equal(scarewareAwarenessArticle.level, "Low", `scareware awareness article expected Low, got ${scarewareAwarenessArticle.level} (${scarewareAwarenessArticle.score})`);
assert.equal(scoring.shouldShowUserWarning(scarewareAwarenessArticle), false, "passive scareware education must remain quiet");

console.log(`Passed ClariFi scoring fixtures.`);
