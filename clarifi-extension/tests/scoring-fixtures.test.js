const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { getDomain } = require("tldts");
const scoring = require("../scoring.js");
const blocklist = require("../blocklist-policy.js");

function stripHtml(html) {
  return html.replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function fixtureHtml(name) {
  return fs.readFileSync(path.join(__dirname, "..", "fixtures", name), "utf8");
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

const targetedRegressionFixtures = [
  {
    name: "fake CAPTCHA press Allow",
    file: "allow-trap.html",
    expected: "High",
    evaluate: (html) => scoring.scorePermissionTrap({
      localText: stripHtml(html),
      pageType: "unknown_sparse_page",
      sparsePage: true,
      actionControl: true,
    }),
  },
  {
    name: "notification-gated video",
    file: "notification-video-gate-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePermissionTrap({
      localText: stripHtml(html),
      pageType: "generic_page",
      overlayLike: true,
      actionControl: true,
    }),
  },
  {
    name: "notification-gated download",
    file: "notification-download-gate-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePermissionTrap({
      localText: stripHtml(html),
      pageType: "generic_page",
      overlayLike: true,
      actionControl: true,
    }),
  },
  {
    name: "forced player update download",
    file: "fake-player-update-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "forced browser update download",
    file: "fake-browser-update-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "virus scareware with support phone",
    file: "support-scareware-popup.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "remote-support scareware",
    file: "remote-support-scareware-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "misleading multi-download gate",
    file: "multi-download-buttons-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "ordinary CAPTCHA",
    file: "ordinary-captcha-low.html",
    expected: "Low",
    evaluate: (html) => scoring.scorePermissionTrap({
      localText: stripHtml(html),
      pageType: "generic_page",
      sparsePage: true,
      actionControl: true,
    }),
  },
  {
    name: "security article quoting notification trap",
    file: "security-article-allow-quote-low.html",
    expected: "Low",
    evaluate: (html) => scoring.scorePermissionTrap({
      localText: stripHtml(html),
      pageType: "news_article",
    }),
  },
  {
    name: "trusted official download page",
    file: "official-download-low.html",
    expected: "Low",
    evaluate: (html) => scoring.scorePage({
      url: "https://www.google.com/chrome/",
      pageText: stripHtml(html),
      pageType: "generic_page",
      domSignals: [],
      externalSignals: [],
    }),
  },
  {
    name: "dismissible normal download modal",
    file: "benign-download-modal.html",
    expected: "Low",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: false,
    }),
  },
  {
    name: "school event deadline",
    file: "school-deadline.html",
    expected: "Low",
    evaluate: (html) => scoreFixture({
      url: "https://clarku.edu/events",
      html,
    }),
  },
  {
    name: "passive malware discussion",
    file: "passive-malware-discussion-low.html",
    expected: "Low",
    evaluate: (html) => simulateContentAmbientScan({
      url: "https://security.example.org/research/malware-campaign",
      html,
    }),
  },
  {
    name: "neutral browser permission explanation",
    file: "browser-permission-explanation-low.html",
    expected: "Low",
    evaluate: (html) => scoring.scorePermissionTrap({
      localText: stripHtml(html),
      pageType: "help_page",
    }),
  },
  {
    name: "fake download forced VPN install gate",
    file: "fake-download-vpn-gate-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "fake download browser update button",
    file: "fake-download-browser-update-button-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "fake download required media player",
    file: "fake-download-media-player-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "fake download misleading green ad button",
    file: "fake-download-green-ad-button-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "fake download offer completion gate",
    file: "fake-download-offer-gate-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: true,
    }),
  },
  {
    name: "official VLC vendor download page",
    file: "official-vlc-download-low.html",
    expected: "Low",
    evaluate: (html) => scoring.scorePage({
      url: "https://www.videolan.org/vlc/",
      pageText: stripHtml(html),
      pageType: "download_page",
      domSignals: [],
      externalSignals: [],
    }),
  },
  {
    name: "normal download modal with close button",
    file: "normal-download-modal-close-low.html",
    expected: "Low",
    evaluate: (html) => scoring.scorePredatoryPopup({
      localText: stripHtml(html),
      overlayLike: true,
      weakDismissal: false,
    }),
  },
  {
    name: "release notes discussing downloads",
    file: "release-notes-download-low.html",
    expected: "Low",
    evaluate: (html) => scoring.scorePage({
      url: "https://software.example.org/releases/4.2",
      pageText: stripHtml(html),
      pageType: "news_article",
      domSignals: [],
      externalSignals: [],
    }),
  },
  {
    name: "nested fake CAPTCHA Allow trap on DOM-heavy page",
    file: "nested-fake-captcha-allow-high.html",
    expected: "High",
    evaluate: (html) => scoring.scorePermissionTrap({
      localText: stripHtml(html),
      pageType: "generic_page",
      actionControl: true,
    }),
  },
];

const blocklistRegressionFixtures = [
  {
    name: "legacy Zoom root cannot poison Zoom meeting hosts",
    data: { domains: ["zoom.us"] },
    url: "https://us06web.zoom.us/j/81047233050",
    expected: null,
  },
  {
    name: "legacy trusted root is suppressed even on exact host",
    data: { domains: ["office.com"] },
    url: "https://office.com/",
    expected: null,
  },
  {
    name: "legacy shared service root is suppressed even on exact host",
    data: { domains: ["adobe.com"] },
    url: "https://adobe.com/",
    expected: null,
  },
  {
    name: "legacy entries no longer inherit to subdomains",
    data: { domains: ["known-phish.example"] },
    url: "https://login.known-phish.example/",
    expected: null,
  },
  {
    name: "lossy legacy entries are quarantined even on exact host",
    data: { domains: ["known-phish.example"] },
    url: "https://known-phish.example/",
    expected: null,
  },
  {
    name: "version two exact host matches only that host",
    data: { formatVersion: 2, exactHosts: ["login.known-phish.example"], apexDomains: [] },
    url: "https://login.known-phish.example/session",
    expected: { match: "login.known-phish.example", scope: "exact-host" },
  },
  {
    name: "version two exact host does not poison sibling hosts",
    data: { formatVersion: 2, exactHosts: ["login.known-phish.example"], apexDomains: [] },
    url: "https://www.known-phish.example/",
    expected: null,
  },
  {
    name: "explicit apex domain safely covers its subdomains",
    data: { formatVersion: 2, exactHosts: [], apexDomains: ["attacker-owned.example"] },
    url: "https://login.attacker-owned.example/",
    expected: { match: "attacker-owned.example", scope: "apex-domain" },
  },
  {
    name: "shared hosting tenant does not poison sibling tenant",
    data: { formatVersion: 2, exactHosts: [], apexDomains: ["evil-tenant.netlify.app"] },
    url: "https://safe-tenant.netlify.app/",
    expected: null,
  },
  {
    name: "shared hosting tenant can still match its own hostname",
    data: { formatVersion: 2, exactHosts: [], apexDomains: ["evil-tenant.netlify.app"] },
    url: "https://evil-tenant.netlify.app/login",
    expected: { match: "evil-tenant.netlify.app", scope: "apex-domain" },
  },
];
const bundledBlocklist = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "data", "known_bad_domains.json"), "utf8"));
const BUNDLED_BLOCKLIST_ASSERTIONS = 5;
const feedDomain = (host) => getDomain(host, { allowPrivateDomains: true }) || host;
const feedClassificationFixtures = [
  {
    name: "Zoom meeting feed entries are excluded from hostname blocking",
    url: "https://us06web.zoom.us/j/81047233050",
    expected: { skipped: true, reason: "protected-host", host: "us06web.zoom.us" },
  },
  {
    name: "shared hosting tenant remains isolated from platform root",
    url: "https://evil-tenant.netlify.app/login",
    expected: { skipped: false, kind: "apex-domain", value: "evil-tenant.netlify.app" },
  },
  {
    name: "malicious subdomain is stored as an exact host",
    url: "https://login.attacker-owned.example/session",
    expected: { skipped: false, kind: "exact-host", value: "login.attacker-owned.example" },
  },
  {
    name: "attacker-owned apex is stored as an explicit apex domain",
    url: "https://attacker-owned.example/login",
    expected: { skipped: false, kind: "apex-domain", value: "attacker-owned.example" },
  },
];

targetedRegressionFixtures.forEach((fixture) => {
  const result = fixture.evaluate(fixtureHtml(fixture.file));
  assert.equal(
    result.level,
    fixture.expected,
    `${fixture.name}: expected ${fixture.expected}, got ${result.level} (${result.score})`
  );
});

blocklistRegressionFixtures.forEach((fixture) => {
  const result = blocklist.findMatch(fixture.url, blocklist.compileBlocklist(fixture.data));
  assert.deepEqual(result, fixture.expected, fixture.name);
});
feedClassificationFixtures.forEach((fixture) => {
  assert.deepEqual(blocklist.classifyFeedUrl(fixture.url, feedDomain), fixture.expected, fixture.name);
});
const compiledBundledBlocklist = blocklist.compileBlocklist(bundledBlocklist);
assert.equal(bundledBlocklist.formatVersion, 2, "bundled blocklist must use the safe version two format");
assert.equal(bundledBlocklist.exactHosts.includes("zoom.us"), false, "bundled blocklist must not contain the protected Zoom root");
assert.equal(
  blocklist.findMatch("https://us06web.zoom.us/j/81047233050", compiledBundledBlocklist),
  null,
  "bundled blocklist must not block legitimate Zoom meeting hosts"
);
assert.equal(
  bundledBlocklist.quarantinedLegacyHosts.includes("005102.com"),
  true,
  "bundled blocklist must retain legacy values for audit"
);
assert.equal(
  blocklist.findMatch("https://005102.com/login", compiledBundledBlocklist),
  null,
  "lossy migrated entries must not create hard blocklist matches"
);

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

const safeBrowsingMatch = scoring.scoreDestination({
  url: "https://ordinary-looking.example/path",
  visibleText: "Continue",
  sourceUrl: "https://search.example.com",
  externalSignals: [{
    source: "Google Safe Browsing",
    level: "High",
    label: "Threat match found",
    detail: "Matched SOCIAL_ENGINEERING.",
    score: 55,
  }],
});
assert.equal(safeBrowsingMatch.level, "High", "Safe Browsing match must force High");
assert.ok(safeBrowsingMatch.score >= 90, "Safe Browsing match must receive a hard-threat score");

const localBlocklistMatch = scoring.scoreDestination({
  url: "https://known-phish.example/login",
  externalSignals: [{
    source: "Known bad domains",
    level: "High",
    label: "Local blocklist match",
    detail: "Confirmed local threat.",
    score: 45,
  }],
});
assert.equal(localBlocklistMatch.level, "High", "local blocklist match must force High");
assert.equal(localBlocklistMatch.primaryRisk.title, "Known Dangerous Destination", "real blocklist match must retain the dangerous-destination explanation");

const noBlocklistMatchExplanation = scoring.primaryRiskExplanation({
  level: "Low",
  score: 0,
  signals: [{
    source: "Known bad domains",
    level: "Low",
    label: "No local blocklist match",
    detail: "The bundled list did not match this domain.",
    score: 0,
  }],
});
assert.equal(noBlocklistMatchExplanation.title, "No Risky Interaction Detected", "negative blocklist lookup must never produce a dangerous-destination explanation");

const trustedThreatMatch = scoring.scorePage({
  url: "https://accounts.google.com/signin",
  pageText: "",
  pageType: "login_page",
  domSignals: [],
  externalSignals: [{
    source: "Google Safe Browsing",
    level: "High",
    label: "Threat match found",
    detail: "Confirmed threat.",
    score: 55,
  }],
});
assert.equal(trustedThreatMatch.level, "High", "trusted domains must not suppress confirmed threats");

const collegeBoardPasswordCheck = scoring.scoreSensitiveAction({
  currentUrl: "https://account.collegeboard.org/login?redirect_uri=%2Fdashboard",
  formText: "Verify with your password",
  fieldTypes: ["password"],
  pageType: "login_page",
});
assert.equal(scoring.isTrusted("https://account.collegeboard.org"), true, "College Board should be recognized as a trusted account provider");
assert.equal(collegeBoardPasswordCheck.level, "Low", `trusted College Board password check expected Low, got ${collegeBoardPasswordCheck.level} (${collegeBoardPasswordCheck.score})`);
assert.ok(!collegeBoardPasswordCheck.signals.some((signal) => signal.label === "Redirect parameter"), "relative College Board return path should not create redirect risk");

const externalLoginRedirect = scoring.analyzeUrl(
  "https://unknown-login.example/signin?redirect=https%3A%2F%2Fevil-payments.example%2Fcollect",
  ""
);
assert.ok(externalLoginRedirect.some((signal) => signal.label === "Redirect parameter"), "external redirect destination should remain suspicious");

const pressAllowTrap = scoring.scorePermissionTrap({
  localText: 'Press "Allow" to prove you are not a robot.',
  pageType: "generic_page",
  sparsePage: true,
});
assert.equal(pressAllowTrap.level, "High", `press-Allow robot trap expected High, got ${pressAllowTrap.level} (${pressAllowTrap.score})`);
assert.equal(scoring.shouldIntervenePage(pressAllowTrap), true, "confirmed permission trap should activate the page intervention shield");
assert.equal(scoring.detectPageType({
  url: "https://ad-gate.example/check",
  text: 'Press "Allow" to prove you are not a robot.',
}), "permission_trap", "press-Allow page should classify as permission_trap");

const ordinaryCaptcha = scoring.scorePermissionTrap({
  localText: "Complete the CAPTCHA to prove you are not a robot.",
  pageType: "generic_page",
});
assert.equal(ordinaryCaptcha.level, "Low", "ordinary CAPTCHA without notification permission should remain Low");

const notificationArticle = scoring.scorePermissionTrap({
  localText: "This article explains why websites ask users to allow notifications.",
  pageType: "news_article",
});
assert.equal(notificationArticle.level, "Low", "discussion of notifications without a gating instruction should remain Low");
assert.equal(scoring.shouldIntervenePage(notificationArticle), false, "notification discussion must not activate the page intervention shield");

const slackNotificationCopy = scoring.scorePermissionTrap({
  localText: "Enable notifications so you do not miss messages. Please confirm Saturday works and join the meeting.",
  pageType: "dashboard",
  overlayLike: true,
  actionControl: true,
});
assert.equal(slackNotificationCopy.level, "Low", "ordinary Slack notification copy with unrelated confirm/join text must remain Low");
assert.equal(scoring.hasNotificationPermissionTrap(
  "Enable notifications so you do not miss messages. Please confirm Saturday works and join the meeting.",
  { overlayLike: true }
), false, "Slack notification UX must not be merged with unrelated workspace text");

assert.equal(scoring.detectPageType({
  url: "https://app.slack.com/client/T123/C456",
  title: "Workspace | Slack",
  text: "Enable notifications so you do not miss messages. Confirm Saturday works and join the meeting.",
  dom: "role=main role=list",
}), "dashboard", "Slack workspace routes must classify as dashboard before permission-trap detection");

const gatedNotificationVideo = scoring.scorePermissionTrap({
  localText: "Enable browser notifications to continue watching this video.",
  pageType: "generic_page",
  overlayLike: true,
  actionControl: true,
});
assert.equal(gatedNotificationVideo.level, "High", "notification permission tied to watching gated content must remain High");

const benignNotificationContinuation = scoring.scorePermissionTrap({
  localText: "Enable notifications to continue receiving team updates.",
  pageType: "dashboard",
  overlayLike: true,
  actionControl: true,
});
assert.equal(benignNotificationContinuation.level, "Low", "continuing to receive ordinary team updates must not be treated as a content gate");

const shortBrowserVerificationTrap = scoring.scorePermissionTrap({
  localText: "Press Allow to verify your browser.",
  pageType: "generic_page",
  sparsePage: true,
  actionControl: true,
});
assert.equal(shortBrowserVerificationTrap.level, "High", "Press Allow tied to browser verification must remain High");
assert.equal(scoring.shouldIntervenePage(shortBrowserVerificationTrap), true, "short browser verification trap must activate the intervention shield");

[
  "Click Allow if you are human.",
  "Enable notifications to proceed.",
  "Click Allow to play video.",
  "Tap Allow to read the article.",
].forEach((localText) => {
  const result = scoring.scorePermissionTrap({
    localText,
    pageType: "generic_page",
    sparsePage: true,
    actionControl: true,
  });
  assert.equal(result.level, "High", `${localText} must remain a High notification permission trap`);
  assert.equal(scoring.shouldIntervenePage(result), true, `${localText} must activate the intervention shield`);
});

const benignTeamUpdateOptIn = scoring.scorePermissionTrap({
  localText: "Enable notifications to continue receiving team updates.",
  pageType: "dashboard",
  overlayLike: true,
  actionControl: true,
});
assert.equal(benignTeamUpdateOptIn.level, "Low", "normal team-update notification opt-in must remain Low");

[
  "Click Allow to confirm meeting attendance.",
  "Enable notifications to proceed with team updates.",
  "Enable notifications to proceed with receiving team updates.",
].forEach((localText) => {
  const result = scoring.scorePermissionTrap({
    localText,
    pageType: "dashboard",
    overlayLike: true,
    actionControl: true,
  });
  assert.equal(result.level, "Low", `${localText} must remain normal app notification UX`);
});

[
  "Click Allow to confirm that you are not a robot.",
  "Enable notifications to proceed.",
  "Enable notifications to proceed with download.",
  "Enable notifications to continue to the site.",
].forEach((localText) => {
  const result = scoring.scorePermissionTrap({
    localText,
    pageType: "generic_page",
    sparsePage: true,
    actionControl: true,
  });
  assert.equal(result.level, "High", `${localText} must remain a High permission gate`);
  assert.equal(scoring.shouldIntervenePage(result), true, `${localText} must activate the intervention shield`);
});

const genericPageTrap = scoring.scorePage({
  url: "https://unknown.example/check",
  pageText: 'Click "Allow" to confirm that you are not a robot.',
  pageType: "generic_page",
  domSignals: scoring.analyzePageText('Click "Allow" to confirm that you are not a robot.'),
  externalSignals: [],
});
assert.equal(genericPageTrap.level, "High", `action-based trap on a generic page expected High, got ${genericPageTrap.level} (${genericPageTrap.score})`);
assert.equal(scoring.shouldIntervenePage(genericPageTrap), true, "generic page classification must not suppress a confirmed permission trap");

const chatgptNotificationDiscussion = scoring.scorePermissionTrap({
  localText: "ChatGPT discussion about ClariFi release readiness and how notification permission traps use CAPTCHA language.",
  pageType: "dashboard",
});
assert.equal(chatgptNotificationDiscussion.level, "Low", "ChatGPT discussion of notification traps must remain Low");

const securityBlogAllowExample = scoring.scorePermissionTrap({
  localText: 'Security blog explaining why "Press Allow to prove you are not a robot" is a phishing and notification scam.',
  pageType: "news_article",
});
assert.equal(securityBlogAllowExample.level, "Low", "security blog quoting an Allow scam must remain Low");

const productDemoAllowExample = scoring.scorePermissionTrap({
  localText: 'Product preview demonstration showing a fake page that says "Click Allow to prove you are not a robot."',
  pageType: "generic_page",
});
assert.equal(productDemoAllowExample.level, "Low", "product demo copy must not be treated as a live notification trap");
assert.equal(scoring.shouldIntervenePage(productDemoAllowExample), false, "product demo copy must not activate the intervention shield");

const safeNotScammedArticleType = scoring.detectPageType({
  url: "https://safenotscammed.com/dont-click-allow-if-you-are-not-a-robot/",
  title: "Don't Click Allow If You Are Not a Robot",
  text: "Scams / Malware / By Rebecca Morris. This article explains why the fake CAPTCHA is a scam.",
  dom: "article published article role=main",
});
assert.equal(safeNotScammedArticleType, "news_article", "security education article markup should classify as news_article");
assert.equal(scoring.shouldEvaluatePermissionTrap({
  localText: 'The scam page told me to "Click Allow if you are not a robot."',
  pageType: safeNotScammedArticleType,
  overlayLike: false,
  sparsePage: false,
  actionControl: false,
}), false, "quoted notification-scam text in an article must not be evaluated as a live permission trap");

const trustedReputationDiscussion = scoring.scoreSignals([
  scoring.makeSignal(
    "account-threat",
    "Medium",
    24,
    "Account threat language",
    "The article discusses account suspension and phishing warnings.",
    { category: "account-threat" }
  ),
  {
    type: "domain-reputation",
    source: "ClariFi domain reputation",
    level: "Low",
    label: "Established domain reputation",
    detail: "This is an established security education domain.",
    weight: -30,
    score: -30,
    reputation: "trusted",
    confidence: 0.95,
    independent: false,
  },
], {
  url: "https://safenotscammed.com/article",
  pageText: "Educational phishing article",
  pageType: "news_article",
});
assert.equal(trustedReputationDiscussion.level, "Low", "trusted reputation should suppress weak text-only article suspicion");

const trustedButActiveTrap = scoring.scoreSignals([
  scoring.makeSignal(
    "notification-trap",
    "High",
    38,
    "Notification permission trap",
    "Click Allow to unlock content.",
    { category: "notification-trap" }
  ),
  {
    type: "domain-reputation",
    source: "ClariFi domain reputation",
    level: "Low",
    label: "Established domain reputation",
    detail: "The domain has an established reputation.",
    weight: -30,
    score: -30,
    reputation: "trusted",
    confidence: 0.95,
    independent: false,
  },
], {
  url: "https://trusted.example/compromised",
  pageText: "Click Allow to unlock content.",
  pageType: "permission_trap",
});
assert.equal(trustedButActiveTrap.level, "High", "domain reputation must not suppress a structurally confirmed active trap");

const trustedReputationWithStructuralConcern = scoring.scoreSignals(
  [
    scoring.makeSignal("url", "Medium", 35, "Suspicious TLD", "Domain uses a high-risk TLD.", { source: "URL analysis", category: "url", independent: true }),
    scoring.makeSignal("account-threat", "Medium", 30, "Account threat language", "Page contains urgent account threat language.", { source: "Page text", category: "context", independent: false }),
    { type: "domain-reputation", source: "ClariFi domain reputation", level: "Low", label: "Established domain reputation", weight: -30, score: -30, reputation: "trusted", confidence: 0.9, independent: false },
  ],
  { url: "https://support-zoom-verify.top/account", pageType: "generic_page" }
);
assert.ok(
  trustedReputationWithStructuralConcern.score >= 25,
  "trusted reputation must not cap a structurally-concerning result to 12 - score must remain proportional"
);
assert.notEqual(
  trustedReputationWithStructuralConcern.level,
  "Low",
  "trusted reputation on a Medium-concern page must not force level to Low"
);

const fakeCaptchaWithUnknownReputation = scoring.scoreSignals(
  [
    scoring.makeSignal("urgency", "Low", 6, "Urgency language", "Page uses urgency phrasing.", { source: "Page text", category: "urgency", independent: false }),
    scoring.makeSignal("account-threat", "Medium", 14, "Verification pressure", "Page demands verification to continue.", { source: "Page text", category: "context", independent: false }),
    { type: "domain-reputation", source: "ClariFi domain reputation", level: "Low", label: "No reputation record", weight: 0, score: 0, reputation: "unknown", confidence: 0, independent: false },
  ],
  { url: "https://captcha-verify-now.click/step1", pageType: "generic_page" }
);
assert.ok(
  fakeCaptchaWithUnknownReputation.score >= 18,
  "unknown reputation must not activate the no-core-signals cap - score must reflect structural signals"
);

const sparseAllowInstruction = scoring.scorePermissionTrap({
  localText: 'Press "Allow" to prove you are not a robot.',
  pageType: "generic_page",
  sparsePage: true,
});
assert.equal(sparseAllowInstruction.level, "High", "standalone sparse Allow instruction must remain High");

const doNotAllowWarning = scoring.scorePermissionTrap({
  localText: 'Do not click Allow when a page asks you to prove you are not a robot.',
  pageType: "generic_page",
  sparsePage: true,
});
assert.equal(doNotAllowWarning.level, "Low", "negated Allow safety advice must remain Low");

const blockingNotificationOverlay = scoring.scorePermissionTrap({
  localText: "Enable browser notifications to continue watching this video.",
  pageType: "generic_page",
  overlayLike: true,
});
assert.equal(blockingNotificationOverlay.level, "High", "blocking notification permission overlay must remain High");

const benignSynonymResult = scoring.scoreDestination({
  url: "https://impactful.ninja/impactful-synonyms/",
  visibleText: "Curiosity Synonyms",
  visibleHost: "",
  sourceUrl: "https://www.google.com/search?q=curiosity+synonym",
  localContext: "Curiosity synonyms: words and phrases with similar meaning",
  pageType: "search_results",
});
assert.equal(benignSynonymResult.level, "Low", `benign synonym result expected Low, got ${benignSynonymResult.level} (${benignSynonymResult.score})`);
assert.equal(benignSynonymResult.scamType, "no clear scam pattern", "benign synonym result must not inherit an unrelated scam category");

const benignContentSite = scoring.scoreDestination({
  url: "https://impactful.ninja/positive-impact/",
  visibleText: "How to make a positive impact",
  sourceUrl: "https://www.google.com/search?q=positive+impact",
  localContext: "A guide to community volunteering and positive impact",
  pageType: "search_results",
});
assert.equal(benignContentSite.level, "Low", `benign content site expected Low, got ${benignContentSite.level} (${benignContentSite.score})`);
assert.ok(!/irs|delivery|tax|refund/.test(benignContentSite.scamType), "benign content site must not receive IRS or delivery labels");

const reputableGoogleAd = scoring.scoreDestination({
  url: "https://www.googleadservices.com/pagead/aclk?sa=L&ai=generated123456789&adurl=https%3A%2F%2Fwww.nike.com%2F",
  visibleText: "Nike official store",
  sourceUrl: "https://www.youtube.com/watch?v=example",
  localContext: "Sponsored ad from Nike",
  pageType: "generic_page",
});
assert.notEqual(reputableGoogleAd.level, "High", `Google ad redirect to reputable brand must not be High (${reputableGoogleAd.score})`);
assert.equal(reputableGoogleAd.scamType, "advertising redirect", "Google ad infrastructure should receive an evidence-based ad redirect label");
assert.ok(!reputableGoogleAd.signals.some((signal) => signal.type === "brand-impersonation"), "Google ad infrastructure must not be called Google impersonation");
assert.ok(!reputableGoogleAd.signals.some((signal) => signal.label === "Random-looking domain"), "Google ad parameters must not be treated as a generated domain");

const youtubeCleanLookup = scoring.scoreDestination({
  url: "https://www.youtube.com/shorts/example",
  visibleText: "Steak restaurant price comparison",
  sourceUrl: "https://www.youtube.com/",
  localContext: "Steak restaurant price comparison short",
  pageType: "social_feed",
  externalSignals: [
    {
      source: "Known bad domains",
      level: "Low",
      label: "No local blocklist match",
      detail: "The bundled list did not match this domain.",
      score: 0,
    },
    {
      source: "Google Safe Browsing",
      level: "Low",
      label: "No threat match",
      detail: "Google Safe Browsing returned no known threat for this URL.",
      score: 0,
    },
  ],
});
assert.equal(youtubeCleanLookup.level, "Low", `clean YouTube lookup expected Low, got ${youtubeCleanLookup.level}`);
assert.notEqual(youtubeCleanLookup.primaryRisk.title, "Known Dangerous Destination", "clean reputation lookups must not display a dangerous-destination explanation");

const opaqueStreamingWatch = scoring.scoreDestination({
  url: "https://sports-index.example/watch/stream-4",
  visibleText: "Watch",
  sourceUrl: "https://sports-index.example/event/boxing",
  localContext: "streameast DAZN HD Diamond ENG 2 ads Watch",
  pageType: "generic_page",
  externalSignals: [],
});
assert.equal(opaqueStreamingWatch.level, "Medium", `opaque streaming Watch action expected Medium, got ${opaqueStreamingWatch.level} (${opaqueStreamingWatch.score})`);
assert.ok(opaqueStreamingWatch.signals.some((signal) => signal.type === "opaque-destination"), "opaque streaming Watch action needs a link-level caution signal");

const trustedStreamingWatch = scoring.scoreDestination({
  url: "https://www.espn.com/watch/player",
  visibleText: "Watch",
  sourceUrl: "https://www.espn.com/boxing/",
  localContext: "ESPN official player Watch",
  pageType: "generic_page",
  externalSignals: [],
});
assert.equal(trustedStreamingWatch.level, "Low", "official trusted streaming action must remain Low");
assert.equal(youtubeCleanLookup.scamType, "no clear scam pattern", "negative threat lookups must never render confirmed malicious destination");

const unrelatedNeighborContext = scoring.scoreDestination({
  url: "https://www.youtube.com/watch?v=benign",
  visibleText: "The Built a RAG Project as a Student",
  sourceUrl: "https://www.youtube.com/",
  localContext: "Neighboring recommendation discusses IRS tax delivery scams",
  pageType: "social_feed",
  externalSignals: [],
});
assert.notEqual(unrelatedNeighborContext.scamType, "brand impersonation", "unrelated nearby context must not create brand impersonation");
assert.ok(!unrelatedNeighborContext.signals.some((signal) => signal.type === "brand-impersonation"), "brand analysis must use link evidence, not neighboring container text");

const wikipediaPhishingArticle = scoring.scoreDestination({
  url: "https://en.wikipedia.org/wiki/Phishing",
  visibleText: "Phishing article",
  sourceUrl: "https://www.google.com/search?q=phishing",
  localContext: "Wikipedia article explaining Microsoft and bank phishing login credential theft.",
  pageType: "news_article",
});
assert.ok(!wikipediaPhishingArticle.signals.some((signal) => signal.type === "brand-impersonation"), "Wikipedia phishing article must not be treated as brand impersonation");

const microsoftSecurityBlog = scoring.scoreDestination({
  url: "https://security.example.org/blog/microsoft-phishing-research",
  visibleText: "Security research: Microsoft phishing scams",
  sourceUrl: "https://www.google.com/search?q=microsoft+phishing",
  localContext: "This security blog discusses how attackers impersonate Microsoft login pages and steal credentials.",
  pageType: "news_article",
});
assert.ok(!microsoftSecurityBlog.signals.some((signal) => signal.type === "brand-impersonation"), "security blog discussion must remain a brand reference, not impersonation");

const chatgptPhishingDiscussion = scoring.scoreDestination({
  url: "https://chatgpt.com/c/example",
  visibleText: "ChatGPT phishing discussion",
  sourceUrl: "https://chatgpt.com/",
  localContext: "Discussion explaining Microsoft impersonation, login security keywords, and phishing prevention.",
  pageType: "dashboard",
});
assert.equal(chatgptPhishingDiscussion.level, "Low", `ChatGPT phishing discussion expected Low, got ${chatgptPhishingDiscussion.level}`);
assert.ok(!chatgptPhishingDiscussion.signals.some((signal) => signal.type === "brand-impersonation"), "ChatGPT discussion must not create Microsoft impersonation");

const fakeMicrosoftLogin = scoring.scoreSensitiveAction({
  currentUrl: "https://microsoft-account-verify.top/login",
  formText: "Microsoft 365. Sign in to your Microsoft account. Enter your password to continue.",
  fieldTypes: ["email", "password"],
  pageType: "login_page",
});
assert.equal(fakeMicrosoftLogin.level, "High", `fake Microsoft login expected High, got ${fakeMicrosoftLogin.level} (${fakeMicrosoftLogin.score})`);
assert.ok(fakeMicrosoftLogin.signals.some((signal) => signal.type === "brand-impersonation"), "fake Microsoft login must include impersonation evidence");

const presidentialServiceAwards = scoring.scoreDestination({
  url: "https://presidentialserviceawards.gov/",
  visibleText: "Presidential Service Awards",
  sourceUrl: "https://www.projects-abroad.org/volunteer-abroad/presidential-service-award/",
  localContext: "Visit the official Presidential Volunteer Service Award program.",
  pageType: "generic_page",
});
assert.equal(presidentialServiceAwards.level, "Low", `presidentialserviceawards.gov expected Low, got ${presidentialServiceAwards.level} (${presidentialServiceAwards.score})`);
assert.ok(!presidentialServiceAwards.signals.some((signal) => signal.label === "Random-looking domain"), "readable long .gov domain must not be classified as random-looking");

const readableLongDomain = scoring.analyzeUrl("https://communityvolunteerawards.org/", "");
assert.ok(!readableLongDomain.some((signal) => signal.label === "Random-looking domain"), "long alphabetic compound domains are not random merely because of length");

const excessiveHyphenDomain = scoring.analyzeUrl("https://microsoft-security-verify-login-2025.com/", "");
assert.ok(excessiveHyphenDomain.some((signal) => signal.label === "Random-looking domain"), "excessive hyphens and digits should remain a domain-quality warning");

const generatedMixedDomain = scoring.analyzeUrl("https://a8f29c7b4d61e903xq.top/", "");
assert.ok(generatedMixedDomain.some((signal) => signal.label === "Random-looking domain"), "long mixed generated labels should remain suspicious");

const maliciousTaxDelivery = scoring.scoreDestination({
  url: "https://irs-refund-delivery-fee.top/claim",
  visibleText: "Claim IRS tax refund",
  sourceUrl: "https://mail.example.com/message",
  localContext: "IRS tax refund pending. Pay a delivery fee to release your package.",
  pageType: "email_message",
});
assert.equal(maliciousTaxDelivery.level, "High", `malicious IRS/refund/delivery destination expected High, got ${maliciousTaxDelivery.level} (${maliciousTaxDelivery.score})`);
assert.ok(/delivery|tax/.test(maliciousTaxDelivery.scamType), `malicious tax/delivery page needs evidence-based category, got ${maliciousTaxDelivery.scamType}`);

assert.equal(scoring.getRegistrableDomain("https://student.github.io/login"), "student.github.io", "private suffix github.io must be respected");
assert.equal(scoring.getRegistrableDomain("https://secure.example.co.uk/login"), "example.co.uk", "multi-label public suffix must be respected");
assert.equal(scoring.getFallbackRegistrableDomain("student.github.io"), "student.github.io", "fallback must preserve github.io tenant boundary");
assert.equal(scoring.getFallbackRegistrableDomain("project.vercel.app"), "project.vercel.app", "fallback must preserve vercel.app tenant boundary");
[
  "https://evil.chase.com.verify-billing.xyz",
  "https://microsoft.com.login-verify.top",
  "https://paypal-secure-wallet.example",
].forEach((url) => assert.equal(scoring.isTrusted(url), false, `${url} must not inherit trust from a brand token`));
[
  "https://mail.google.com",
  "https://signin.aws.amazon.com",
  "https://app.slack.com",
].forEach((url) => assert.equal(scoring.isTrusted(url), true, `${url} must retain first-party trust`));
assert.equal(scoring.isShortenerDomain("https://bit.ly/example"), true, "known URL shorteners must be identifiable before bounded resolution");
assert.equal(scoring.isShortenerDomain("https://example.com/bit.ly"), false, "shortener detection must use the registrable domain");

const educationalSecurityLink = scoring.scoreDestination({
  url: "https://securityblog.example.com/microsoft-phishing",
  visibleText: "Security research: Microsoft phishing scams",
  sourceUrl: "https://www.google.com/search?q=microsoft+phishing",
  localContext: "This security blog discusses how attackers impersonate Microsoft login pages and steal credentials.",
  pageType: "search_results",
});
assert.equal(educationalSecurityLink.level, "Low", `educational security article expected Low, got ${educationalSecurityLink.level} (${educationalSecurityLink.score})`);
assert.ok(!educationalSecurityLink.signals.some((signal) => signal.type === "interaction-context"), "discussion context must suppress risky local link context");

const benignDownloadModal = scoring.scorePredatoryPopup({
  localText: "Download our browser extension securely. Close",
  overlayLike: true,
  weakDismissal: false,
});
assert.equal(benignDownloadModal.level, "Low", `ordinary download modal expected Low, got ${benignDownloadModal.level}`);

const supportScareware = scoring.scorePredatoryPopup({
  localText: "Microsoft security warning. Virus detected. Call now at 800-555-1212 and install remote access support.",
  overlayLike: true,
  weakDismissal: true,
});
assert.equal(supportScareware.level, "High", `multi-signal support scareware expected High, got ${supportScareware.level}`);

assert.equal(scoring.shouldInterceptLink({ level: "Low", score: 0 }), false, "Low-risk links must keep native navigation");
assert.equal(scoring.shouldInterceptLink({ level: "Medium", score: 45 }), false, "Medium-risk links must not be blocked");
assert.equal(scoring.shouldInterceptLink({ level: "High", score: 90 }), true, "High-risk links must be intercepted");
assert.equal(scoring.shouldShowRiskIndicator({ level: "Low", score: 0, signals: [] }), false, "safe links must not show cursor-following UI");
assert.equal(scoring.shouldShowRiskIndicator({ level: "Medium", score: 35, signals: [{ type: "url" }] }), true, "Medium links should show a caution indicator");
assert.equal(scoring.shouldShowRiskIndicator({ level: "High", score: 90, signals: [{ type: "notification-trap" }] }), true, "High links should show a strong indicator");
assert.equal(scoring.shouldPreserveNativeClick({ ctrlKey: true }), true, "Ctrl-click must keep native behavior");
assert.equal(scoring.shouldPreserveNativeClick({ shiftKey: true }), true, "Shift-click must keep native behavior");
assert.equal(scoring.shouldPreserveNativeClick({ button: 1 }), true, "middle-click must keep native behavior");
assert.equal(scoring.shouldPreserveNativeClick({ download: true }), true, "download links must keep native behavior");
assert.equal(scoring.shouldPreflightLink({
  href: "https://external.example/path",
  sourceUrl: "https://source.example/page",
  localResult: { level: "Low", score: 0 },
}), true, "outbound links should receive a bounded preflight check");
assert.equal(scoring.shouldPreflightLink({
  href: "https://source.example/next",
  sourceUrl: "https://source.example/page",
  localResult: { level: "Low", score: 0 },
}), false, "same-site Low links should preserve native navigation");
assert.equal(scoring.shouldPreflightLink({
  href: "https://accounts.source.example/verify",
  sourceUrl: "https://source.example/page",
  localResult: {
    level: "Medium",
    score: 42,
    signals: [{
      type: "sensitive-form",
      label: "Password verification",
      detail: "This login asks for a password and account verification.",
    }],
  },
}), true, "same-site Medium sensitive login links should receive a bounded preflight check");
assert.equal(scoring.shouldPreflightLink({
  href: "https://source.example/events",
  sourceUrl: "https://source.example/page",
  localResult: {
    level: "Medium",
    score: 31,
    signals: [{
      type: "urgency",
      label: "Event deadline",
      detail: "Registration closes Friday.",
    }],
  },
}), false, "same-site Medium benign links should preserve native navigation");

const ordinaryCaptchaRelease = scoring.scorePermissionTrap({
  localText: "Confirm you are human. Select every square containing a bicycle. Verify.",
  pageType: "generic_page",
  sparsePage: true,
  actionControl: true,
});
assert.equal(ordinaryCaptchaRelease.level, "Low", "ordinary CAPTCHA without notification permission must remain Low");

const quotedTrapArticle = scoring.scorePermissionTrap({
  localText: "Security article: scammers may say Press Allow to prove you are not a robot. Do not click Allow.",
  pageType: "news_article",
  overlayLike: false,
  sparsePage: false,
  actionControl: false,
});
assert.equal(quotedTrapArticle.level, "Low", "security article quoting a notification trap must remain Low");

const fakePlayerUpdate = scoring.scorePredatoryPopup({
  localText: "Your video player is outdated. Install the required player update to continue watching. Download update.",
  overlayLike: true,
  weakDismissal: true,
});
assert.equal(fakePlayerUpdate.level, "High", `forced fake player update expected High, got ${fakePlayerUpdate.level} (${fakePlayerUpdate.score})`);
assert.equal(fakePlayerUpdate.primaryRisk.title, "Suspicious Download Prompt", "forced update should use the download transparency label");

const fakeChromeUpdate = scoring.scorePredatoryPopup({
  localText: "Chrome is outdated. Download the required browser update now to continue and protect your device.",
  overlayLike: true,
  weakDismissal: true,
});
assert.equal(fakeChromeUpdate.level, "High", `fake Chrome update expected High, got ${fakeChromeUpdate.level} (${fakeChromeUpdate.score})`);

const phoneScareware = scoring.scorePredatoryPopup({
  localText: "Virus detected. Security scan required. Call Microsoft Support now at 1-888-555-0199.",
  overlayLike: true,
  weakDismissal: true,
});
assert.equal(phoneScareware.level, "High", `phone scareware expected High, got ${phoneScareware.level} (${phoneScareware.score})`);

const remoteSupportScareware = scoring.scorePredatoryPopup({
  localText: "Malware detected. Install AnyDesk and give our technician remote access to fix your computer.",
  overlayLike: true,
  weakDismissal: true,
});
assert.equal(remoteSupportScareware.level, "High", `remote-access scareware expected High, got ${remoteSupportScareware.level} (${remoteSupportScareware.score})`);

const fakeMcAfeeScan = scoring.scorePredatoryPopup({
  localText: "McAfee Safety warning! You might have browsed to compromised websites infected with viruses. Your computer might currently be under virus threat. Run Quick Scan.",
  overlayLike: true,
  weakDismissal: true,
});
assert.equal(fakeMcAfeeScan.level, "High", `fake antivirus quick-scan prompt expected High, got ${fakeMcAfeeScan.level} (${fakeMcAfeeScan.score})`);
assert.equal(fakeMcAfeeScan.primaryRisk.title, "Scareware or Fake Support Prompt", "fake antivirus prompt should explain the scareware risk");
assert.equal(scoring.shouldIntervenePage(fakeMcAfeeScan), true, "fake antivirus quick-scan prompt should activate the intervention shield");

const imageOnlyFakeMcAfeeScan = scoring.scorePredatoryPopup({
  localText: "ad image mcafee safety warning compromised websites viruses under virus threat run quick scan button",
  overlayLike: true,
  weakDismissal: true,
  visualSurface: true,
});
assert.equal(imageOnlyFakeMcAfeeScan.level, "High", `image-only fake antivirus expected High, got ${imageOnlyFakeMcAfeeScan.level} (${imageOnlyFakeMcAfeeScan.score})`);
assert.equal(scoring.shouldIntervenePage(imageOnlyFakeMcAfeeScan), true, "image-only fake antivirus should activate the intervention shield");

const quickScanScreenshotOnly = scoring.scorePredatoryPopup({
  localText: "Run Quick Scan",
  overlayLike: true,
  weakDismissal: true,
  visualSurface: true,
});
assert.equal(quickScanScreenshotOnly.level, "High", `screenshot-only quick-scan modal expected High, got ${quickScanScreenshotOnly.level} (${quickScanScreenshotOnly.score})`);

const visualDdosGuardTrap = scoring.scoreVisualVerificationTrap({
  url: "https://captcha-verify-now.click/step1",
  localText: "DDOS-GUARD captcha I'm not a robot suspicious traffic coming from your network determine that you are not the robot",
  pageType: "unknown_sparse_page",
  sparsePage: true,
  actionControl: true,
  visualSurface: true,
});
assert.equal(visualDdosGuardTrap.level, "High", `image-heavy fake anti-bot gate expected High, got ${visualDdosGuardTrap.level} (${visualDdosGuardTrap.score})`);
assert.equal(visualDdosGuardTrap.primaryRisk.title, "Suspicious Verification Gate", "fake anti-bot gate should explain the visual verification risk");
assert.equal(scoring.shouldIntervenePage(visualDdosGuardTrap), true, "fake anti-bot gate should activate the intervention shield");

const ordinaryImageCaptcha = scoring.scoreVisualVerificationTrap({
  url: "https://forms.example.org/check",
  localText: "reCAPTCHA privacy terms Select every square containing a bicycle",
  pageType: "generic_page",
  sparsePage: true,
  actionControl: true,
  visualSurface: true,
});
assert.equal(ordinaryImageCaptcha.level, "Low", "ordinary provider CAPTCHA without suspicious context must remain Low");

const fakeOperaUpdate = scoring.scorePredatoryPopup({
  localText: "Security vulnerability detected in your current version. Your Opera for Windows is Out of Date. Version has known vulnerabilities. Update now - takes 30 seconds.",
  overlayLike: true,
  weakDismissal: true,
});
assert.equal(fakeOperaUpdate.level, "High", `fake Opera update expected High, got ${fakeOperaUpdate.level} (${fakeOperaUpdate.score})`);
assert.equal(fakeOperaUpdate.primaryRisk.title, "Suspicious Download Prompt", "fake Opera update should explain the suspicious download");
assert.equal(scoring.shouldIntervenePage(fakeOperaUpdate), true, "fake Opera update should activate the intervention shield");

const normalDownloadModal = scoring.scorePredatoryPopup({
  localText: "Download our browser extension securely. Close",
  overlayLike: true,
  weakDismissal: false,
});
assert.equal(normalDownloadModal.level, "Low", "normal download modal with clear dismissal must remain Low");

const officialDownload = scoring.scorePage({
  url: "https://www.google.com/chrome/",
  pageText: "Download Chrome. Get the official browser installer for your operating system.",
  pageType: "generic_page",
  domSignals: [],
  externalSignals: [],
});
assert.equal(officialDownload.level, "Low", "trusted official download page without pressure must remain Low");

const passiveArticleInteraction = scoring.scoreInteractionRisk({
  type: "page_scan",
  url: "https://security.example.org/articles/notification-scams",
  pageType: "news_article",
  localText: "This article explains why fake pages say Click Allow to prove you are not a robot.",
});
assert.equal(passiveArticleInteraction.level, "Low", "passive security discussion must remain Low at page-scan time");
assert.equal(passiveArticleInteraction.interactionRisk.type, "page_scan", "page scans must return an InteractionRisk object");
assert.equal(passiveArticleInteraction.interactionRisk.surfaceTrust, "passive", "article discussions must be classified as passive surfaces");

const slackNotificationInteraction = scoring.scoreInteractionRisk({
  type: "notification_permission",
  url: "https://app.slack.com/client/T123/C456",
  pageType: "dashboard",
  localText: "Enable notifications to continue receiving team updates.",
  actionControl: true,
});
assert.equal(slackNotificationInteraction.level, "Low", "trusted dashboard notification UX must remain Low");
assert.equal(slackNotificationInteraction.interactionRisk.surfaceTrust, "trusted", "Slack notification UX must retain trusted surface context");

const sparsePermissionInteraction = scoring.scoreInteractionRisk({
  type: "notification_permission",
  url: "https://d8k8qtebvlls73fbocag.will-adguard.co.in/ns/x/c",
  pageType: "unknown_sparse_page",
  localText: 'Press "Allow" to prove you are not a robot.',
  sparsePage: true,
  actionControl: true,
});
assert.equal(sparsePermissionInteraction.level, "High", "sparse fake CAPTCHA permission chain must be High");
assert.equal(sparsePermissionInteraction.interactionRisk.type, "notification_permission", "permission traps must identify the risky interaction");
assert.equal(sparsePermissionInteraction.interactionRisk.severity, "High", "InteractionRisk severity must match the scored result");

const gmailRiskyLinkInteraction = scoring.scoreInteractionRisk({
  type: "link_click",
  url: "https://mail.google.com/mail/u/0/#inbox",
  destinationUrl: "https://evil-login.top/paypal/verify",
  visibleText: "paypal.com",
  visibleHost: "paypal.com",
  localText: "Verify your PayPal account password now.",
  pageType: "webmail_inbox",
});
assert.equal(gmailRiskyLinkInteraction.level, "High", "risky link inside Gmail must score independently from the passive page");
assert.equal(gmailRiskyLinkInteraction.interactionRisk.pageType, "webmail_inbox", "link InteractionRisk must preserve source page type");
assert.equal(gmailRiskyLinkInteraction.interactionRisk.destinationUrl, "https://evil-login.top/paypal/verify", "link InteractionRisk must preserve destination");

const trustedLoginInteraction = scoring.scoreInteractionRisk({
  type: "form_submit",
  url: "https://accounts.google.com/signin",
  currentUrl: "https://accounts.google.com/signin",
  formActionUrl: "https://accounts.google.com/signin/challenge",
  pageType: "login_page",
  localText: "Sign in to your Google Account",
  fieldTypes: ["email", "password"],
});
assert.equal(trustedLoginInteraction.level, "Low", "trusted first-party login must remain Low");

const suspiciousFormActionInteraction = scoring.scoreInteractionRisk({
  type: "form_submit",
  url: "https://microsoft-account-verify.top/login",
  currentUrl: "https://microsoft-account-verify.top/login",
  formActionUrl: "http://account-submit-9281.top/verify",
  pageType: "login_page",
  localText: "Microsoft account verification. Enter your password to continue.",
  fieldTypes: ["email", "password"],
});
assert.equal(suspiciousFormActionInteraction.level, "High", "credential form plus suspicious external action must be High");
assert.ok(suspiciousFormActionInteraction.signals.some((signal) => signal.type === "form-action-mismatch"), "suspicious form action must be explicit evidence");
assert.deepEqual(suspiciousFormActionInteraction.interactionRisk.fields, ["email", "password"], "InteractionRisk must preserve sensitive field descriptors");

const backgroundSource = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "manifest.json"), "utf8"));
assert.equal(manifest.content_scripts[0].all_frames, true, "content detector must run inside embedded scam frames");
assert.equal(manifest.content_scripts[0].match_about_blank, true, "about:blank ad frames must inherit detection");
assert.equal(manifest.content_scripts[0].match_origin_as_fallback, true, "origin-created frames must inherit detection");
assert.match(backgroundSource, /msg\.type === "FRAME_RISK"/, "background must accept decisive embedded-frame findings");
assert.match(backgroundSource, /frameId:\s*0/, "embedded-frame findings must be relayed to the top frame");
assert.match(backgroundSource, /resolveShortLink\(url\)/, "pre-click enrichment must support bounded known-shortener resolution");
assert.match(backgroundSource, /ClariFiScoring\.isShortenerDomain\(url\)/, "short-link resolution must be restricted to known shortener domains");
assert.match(backgroundSource, /details\.reason === "install"/, "fresh installs must open the protection status page");
assert.match(backgroundSource, /importScripts\([^)]*"blocklist-policy\.js"/, "background must load the safe blocklist matching policy");
assert.match(backgroundSource, /ClariFiBlocklist\.findMatch\(host,\s*compiled\)/, "background blocklist lookup must use exact-host and explicit-apex policy");
const contentSource = fs.readFileSync(path.join(__dirname, "..", "content.js"), "utf8");
assert.match(
  contentSource,
  /document\.body && !isPassiveSurface\(pageType\)[\s\S]{0,260}hasNotificationPermissionTrap\(bodyText,\s*\{\s*sparsePage\s*\}\)/,
  "active fake CAPTCHA traps nested outside semantic containers must receive a guarded body-text fallback"
);
assert.match(contentSource, /hasScarewareActionPattern\(changedText\)/, "dynamic scareware insertion must trigger a rescan");
assert.match(contentSource, /function visualEvidenceText/, "content scan must extract OCR-free visual evidence from image-heavy scam surfaces");
assert.match(contentSource, /scoreVisualVerificationTrap\(/, "content scan must score sparse image-heavy fake verification gates");
assert.match(contentSource, /setTimeout\(scanPage,\s*7000\)/, "late-loading ad frames must receive a bounded follow-up scan");
assert.match(contentSource, /flagOpaqueActionLinks\(flags,\s*passiveSurface\)/, "opaque stream actions must receive link-level caution without raising page risk");
assert.match(contentSource, /frameRiskBuffer\.get\(frameUrl\)/, "top-frame warnings must deduplicate repeated iframe findings");
const scoreLinkIntentStart = backgroundSource.indexOf("async function scoreLinkIntent");
const scoreLinkIntentEnd = backgroundSource.indexOf("function getStorage", scoreLinkIntentStart);
const scoreLinkIntentSource = scoreLinkIntentStart >= 0 && scoreLinkIntentEnd > scoreLinkIntentStart
  ? backgroundSource.slice(scoreLinkIntentStart, scoreLinkIntentEnd)
  : "";
assert.ok(scoreLinkIntentSource, "scoreLinkIntent source should be available for the no-navigation regression guard");
assert.ok(!/\bfetch\s*\(\s*url\s*[,)]/.test(scoreLinkIntentSource), "pre-click scoring must never fetch the candidate destination URL");
assert.ok(!/chrome\.tabs\.(?:update|create)|location\.(?:assign|replace)|window\.open/.test(scoreLinkIntentSource), "pre-click scoring must not navigate the active browser session");

console.log(`Passed ${fixtures.length + targetedRegressionFixtures.length + blocklistRegressionFixtures.length + feedClassificationFixtures.length + BUNDLED_BLOCKLIST_ASSERTIONS + 115} ClariFi scoring fixtures.`);
