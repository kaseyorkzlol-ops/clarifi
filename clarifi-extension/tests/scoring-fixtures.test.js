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

console.log(`Passed ${fixtures.length + 10} ClariFi scoring fixtures.`);
