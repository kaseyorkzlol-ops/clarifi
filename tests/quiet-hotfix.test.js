const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const extensionDir = path.join(__dirname, "..", "clarifi-extension");
globalThis.tldts = require(path.join(extensionDir, "vendor", "tldts.min.js"));
const scoring = require(path.join(extensionDir, "scoring.js"));
const blocklist = require(path.join(extensionDir, "blocklist-policy.js"));

function assertQuiet(name, result) {
  assert.equal(result.level, "Low", `${name}: expected Low, got ${result.level} (${result.score})`);
  assert.equal(scoring.shouldShowUserWarning(result), false, `${name}: should not show a warning`);
  assert.equal(scoring.shouldInterceptLink(result), false, `${name}: should not intercept`);
}

function assertWarns(name, result) {
  assert.ok(["Medium", "High"].includes(result.level), `${name}: expected Medium/High, got ${result.level} (${result.score})`);
  assert.equal(scoring.shouldShowUserWarning(result), true, `${name}: should show a warning`);
}

function assertNoWarning(name, result) {
  assert.equal(scoring.shouldShowUserWarning(result), false, `${name}: should not show a warning`);
  assert.equal(scoring.shouldInterceptLink(result), false, `${name}: should not intercept`);
}

const quietPages = [
  {
    name: "UMD identity login",
    url: "https://identity.umd.edu/login",
    text: "University of Maryland identity login portal. Sign in with your campus account.",
    dom: "<form><input type=\"password\" autocomplete=\"current-password\"></form>",
  },
  {
    name: "Common App login",
    url: "https://commonapp.org/login",
    text: "Common App applicant account login portal.",
    dom: "<form><input type=\"password\"></form>",
  },
  {
    name: "College Board login",
    url: "https://collegeboard.org/login",
    text: "College Board student account login.",
    dom: "<form><input type=\"password\"></form>",
  },
  {
    name: "LinkedIn job page",
    url: "https://linkedin.com/jobs/view/123456789",
    text: "Job application and internship details. Apply through LinkedIn.",
    dom: "<main><a href=\"/jobs/view/123456789\">Apply</a></main>",
  },
  {
    name: "generic club login",
    url: "https://myclub.org/login",
    text: "Member portal account login for a local club.",
    dom: "<form><input type=\"password\"></form>",
  },
  {
    name: "normal scholarship page",
    url: "https://communityfoundation.org/scholarships/apply",
    text: "Scholarship application deadline, eligibility, award amount, essay requirements, and school transcript instructions.",
    dom: "<main><h1>Scholarship Application</h1><a href=\"/apply\">Apply</a></main>",
  },
  {
    name: "Gmail inbox",
    url: "https://mail.google.com/mail/u/0/#inbox",
    text: "Inbox Primary Promotions Updates Compose Refresh More",
    dom: "role=\"main\" aria-label=\"inbox\" data-tooltip=\"refresh\" compose",
  },
  {
    name: "Google search",
    url: "https://www.google.com/search?q=security+scholarship+login",
    text: "Search results for security scholarship login",
    dom: "<form role=\"search\"></form>",
  },
  {
    name: "trusted company dashboard",
    url: "https://sharepoint.com/dashboard",
    text: "Company document dashboard settings profile activity",
    dom: "<table><tr><td>Documents</td></tr></table>",
  },
];

for (const page of quietPages) {
  assertQuiet(page.name, scoring.scorePage({
    url: page.url,
    title: page.name,
    pageText: page.text,
    dom: page.dom,
  }));
}

assertQuiet("ordinary link click stays native", scoring.scoreInteractionRisk({
  type: "link_click",
  url: "https://myclub.org/events",
  destinationUrl: "https://myclub.org/login",
  visibleText: "Member login",
  localText: "Member portal account login",
  sourceUrl: "https://myclub.org/events",
  pageType: "generic_page",
}));

assertQuiet("plain shortener has no warning", scoring.scoreLink({
  url: "https://bit.ly/ordinary-resource",
  visibleText: "Read more",
  localContext: "Interesting article from the club newsletter.",
  sourceUrl: "https://myclub.org/news",
}));

const hcpssLibraryTile = scoring.scoreLink({
  url: "https://catalog.hcpss.org/client/en_US/default",
  visibleText: "HC Library Stream.Download.Learn",
  localContext: "HCPSS instructional apps portal. HC Library. Stream.Download.Learn. eBooks & Databases. Library Catalog. School district resources. Canvas Clever.",
  sourceUrl: "https://hcpss.me/",
  pageType: "dashboard",
});
assertQuiet("HCPSS HC Library tile stays quiet", hcpssLibraryTile);
assert.ok(hcpssLibraryTile.score < 25, `HCPSS tile should score below 25, got ${hcpssLibraryTile.score}`);
assert.equal(scoring.shouldShowRiskIndicator(hcpssLibraryTile), false, "HCPSS tile should not show a risk indicator");
assert.equal(hcpssLibraryTile.signals.some((signal) => signal.type === "opaque-destination"), false, "HCPSS tile should not get opaque streaming evidence");

const sketchyStreamingLink = scoring.scoreLink({
  url: "https://free-live-streams.xyz/watch/game",
  visibleText: "Watch live stream",
  localContext: "Free live stream mirror. Server 2 player 1. Disable ads and popups to continue.",
  sourceUrl: "https://free-live-streams.xyz/",
  pageType: "generic_page",
});
assertWarns("sketchy streaming index still flags opaque destination", sketchyStreamingLink);
assert.equal(sketchyStreamingLink.signals.some((signal) => signal.type === "opaque-destination"), true, "sketchy streaming context should keep opaque-destination evidence");

assertWarns("reported sketchy stream click warns", scoring.scoreInteractionRisk({
  type: "link_click",
  url: "https://free-sports-streams.example/",
  sourceUrl: "https://free-sports-streams.example/",
  destinationUrl: "https://random-stream-site.example/watch",
  visibleText: "Watch stream",
  localText: "free live stream mirror server 2 player ads popups",
}));

assertQuiet("school library streaming portal stays quiet", scoring.scoreLink({
  url: "https://school.edu/video-production",
  visibleText: "Watch tutorial video",
  localContext: "School streaming database library catalog eBooks databases video production Canvas Clever Google Meet Office 365.",
  sourceUrl: "https://school.edu/",
  pageType: "dashboard",
}));

assertQuiet("shortener with generic login context only has no warning", scoring.scoreLink({
  url: "https://bit.ly/login",
  visibleText: "Login",
  localContext: "Member login account portal",
  sourceUrl: "https://myclub.org/events",
}));

assertWarns("shortener with concrete threat and credential context", scoring.scoreLink({
  url: "https://bit.ly/verify-now",
  visibleText: "Verify account",
  localContext: "Urgent account suspended. Verify your password, security code, and payment card now.",
  sourceUrl: "https://mail.google.com",
}));

assertWarns("fake CAPTCHA notification permission", scoring.scoreInteractionRisk({
  type: "notification_permission",
  url: "https://captcha-check.example",
  localText: "Press Allow to continue. Click Allow to verify you are not a robot and watch the video.",
  overlayLike: true,
  sparsePage: true,
  actionControl: true,
}));

assertWarns("fake browser update scareware", scoring.scorePredatoryPopup({
  localText: "Virus detected. Browser locked. Download update now and call support to remove malware. Remote access required.",
  overlayLike: true,
  weakDismissal: true,
  visualSurface: true,
}));

assertWarns("forced update prompt", scoring.scorePredatoryPopup({
  localText: "Required download. Install this browser update now to continue watching.",
  overlayLike: true,
  weakDismissal: true,
  visualSurface: true,
}));

assertWarns("brand impersonation with domain mismatch", scoring.scoreLink({
  url: "https://paypa1-secure-login.xyz/login",
  visibleText: "PayPal secure login",
  localContext: "Verify your account password to continue.",
  sourceUrl: "https://mail.google.com",
}));

assertWarns("paypa1.com lookalike with PayPal action", scoring.scoreLink({
  url: "https://paypa1.com/login",
  visibleText: "PayPal login verify account",
  localContext: "PayPal login verify account",
}));

assertWarns("micros0ft.com lookalike with Microsoft action", scoring.scoreLink({
  url: "https://micros0ft.com/login",
  visibleText: "Microsoft login verify account",
  localContext: "Microsoft login verify account",
}));

assertWarns("app1e-support.com lookalike with Apple action", scoring.scoreLink({
  url: "https://app1e-support.com/login",
  visibleText: "Apple support login",
  localContext: "Apple support login",
}));

assertWarns("amaz0n-prime.com lookalike with Amazon action", scoring.scoreLink({
  url: "https://amaz0n-prime.com/login",
  visibleText: "Amazon Prime login verify account",
  localContext: "Amazon Prime login verify account",
}));

assertWarns("g00gle-login.com lookalike with Google action", scoring.scoreLink({
  url: "https://g00gle-login.com/login",
  visibleText: "Google login verify account",
  localContext: "Google login verify account",
}));

assertQuiet("brand discussion article stays quiet", scoring.scoreLink({
  url: "https://securityjournal.example/paypal-scam-analysis",
  visibleText: "PayPal scam analysis",
  localContext: "Article discussing PayPal phishing scams and Microsoft account attacks for awareness training.",
}));

assertWarns("payment credential form on suspicious domain", scoring.scoreSensitiveAction({
  currentUrl: "https://paypa1-secure-login.xyz/login",
  formActionUrl: "https://paypa1-secure-login.xyz/submit",
  formText: "PayPal verify your account password security code and card number.",
  fieldTypes: ["password", "security code", "card number"],
  pageType: "login_page",
}));

const suspendedPasswordForm = scoring.scoreSensitiveAction({
  currentUrl: "https://account-secure-login.com",
  formText: "Account suspended verify immediately enter password",
});
assertWarns("account suspended password form warns", suspendedPasswordForm);
assert.equal(scoring.shouldShowBlockingModal(suspendedPasswordForm), true, "account-threat password form should block");

const unauthorizedPasswordForm = scoring.scoreSensitiveAction({
  currentUrl: "https://account-secure-login.com",
  formText: "Security alert unauthorized login enter password to continue",
});
assertWarns("unauthorized-login password form warns", unauthorizedPasswordForm);
assert.equal(scoring.shouldShowBlockingModal(unauthorizedPasswordForm), true, "unauthorized-login password form should block");

const deliveryFeeCardForm = scoring.scoreSensitiveAction({
  currentUrl: "https://delivery-fee-secure.com",
  formText: "Delivery failed pay shipping fee card number cvv",
});
assertWarns("delivery fee card form warns", deliveryFeeCardForm);
assert.equal(scoring.shouldShowBlockingModal(deliveryFeeCardForm), true, "delivery-fee payment form should block");

assertWarns("seed phrase form on untrusted domain", scoring.scoreSensitiveAction({
  currentUrl: "https://wallet-restore.com",
  formText: "Restore wallet seed phrase recovery phrase",
}));

assertWarns("OTP form on untrusted verify-account domain", scoring.scoreSensitiveAction({
  currentUrl: "https://account-secure-login.com",
  formText: "Verify your account security code OTP",
}));

assertQuiet("known auth provider OTP stays quiet", scoring.scoreSensitiveAction({
  currentUrl: "https://example.okta.com/login",
  formText: "Verify your account security code OTP",
}));

assertQuiet("school provider OTP stays quiet", scoring.scoreSensitiveAction({
  currentUrl: "https://clever.com/oauth/authorize",
  formText: "Student login security code OTP",
}));

assertQuiet("ordinary password login form stays quiet", scoring.scoreSensitiveAction({
  currentUrl: "https://myclub.org/login",
  formText: "Member login password",
}));

assertQuiet("Stripe checkout stays quiet", scoring.scoreSensitiveAction({
  currentUrl: "https://stripe.com/checkout",
  formText: "Checkout card number cvv billing address",
}));

assertQuiet("PayPal checkout stays quiet", scoring.scoreSensitiveAction({
  currentUrl: "https://paypal.com/checkout",
  formText: "Checkout payment card billing address",
}));

assertQuiet("Square checkout stays quiet", scoring.scoreSensitiveAction({
  currentUrl: "https://squareup.com/checkout",
  formText: "Checkout card number cvv billing address",
}));

assertQuiet("school fee payment portal stays quiet", scoring.scoreSensitiveAction({
  currentUrl: "https://payments.hcpss.org/fees",
  formText: "School activity fee payment card number cvv",
}));

assertNoWarning("public preview school login remains non-warning", scoring.scoreSensitiveAction({
  currentUrl: "https://school-login.vercel.app",
  formText: "School district student login password",
}));

assertQuiet("article explaining seed phrases stays quiet", scoring.scorePage({
  url: "https://cybertraining.example/articles/seed-phrases",
  title: "Cybersecurity training",
  pageText: "This classroom cybersecurity training article explains what a seed phrase is and how fake CAPTCHAs steal passwords. Do not enter passwords on scam pages.",
  dom: "<article></article>",
}));

assertWarns("misleading displayed URL vs href", scoring.scoreLink({
  url: "https://evil-login.example/login",
  visibleHost: "paypal.com",
  visibleText: "paypal.com",
  localContext: "Verify your account password to continue.",
  sourceUrl: "https://mail.google.com",
}));

const data = JSON.parse(fs.readFileSync(path.join(extensionDir, "data", "known_bad_domains.json"), "utf8"));
const compiled = blocklist.compileBlocklist(data);
const exactHost = data.exactHosts.find((entry) => blocklist.normalizeHostname(entry.host || entry) !== "");
assert.ok(exactHost, "known-bad data should include exact hosts");
const exactHostName = blocklist.normalizeHostname(exactHost.host || exactHost);
assert.deepEqual(blocklist.findMatch(exactHostName, compiled), { match: exactHostName, scope: "exact-host" });
assertWarns("known-bad exact domain match", scoring.scoreLink({
  url: `https://${exactHostName}/login`,
  visibleText: "Continue",
  localContext: "Continue",
  sourceUrl: "https://example.org",
  externalSignals: [{
    type: "known-bad",
    level: "High",
    risk: "High",
    weight: 45,
    label: "Local blocklist match",
    detail: `Host matched local blocklist entry: ${exactHostName}.`,
    source: "Local blocklist",
    category: "reputation",
  }],
}));

const protectedCompiled = blocklist.compileBlocklist({
  formatVersion: 3,
  exactHosts: [{ host: "badtenant.blogspot.com" }],
  apexDomains: [{ domain: "blogspot.com" }],
});
assert.deepEqual(blocklist.findMatch("badtenant.blogspot.com", protectedCompiled), { match: "badtenant.blogspot.com", scope: "exact-host" });
assert.equal(blocklist.findMatch("normal.blogspot.com", protectedCompiled), null);

const labelOnlyPayment = scoring.scoreSignals([
  scoring.makeSignal("interaction-context", "Low", 0, "payment password billing account", "security code payment pressure", {
    category: "context",
    source: "Test",
    independent: false,
  }),
], { pageType: "generic_page" });
assert.equal(labelOnlyPayment.combination, "no major combination", "combos must not be inferred from label/detail prose");
assert.equal(scoring.shouldShowUserWarning(labelOnlyPayment), false, "label/detail prose must not produce a warning");

const contentSource = fs.readFileSync(path.join(extensionDir, "content.js"), "utf8");
const backgroundSource = fs.readFileSync(path.join(extensionDir, "background.js"), "utf8");
const popupSource = fs.readFileSync(path.join(extensionDir, "popup.html"), "utf8");
assert.equal(/moveFloating\(preview/.test(contentSource), false, "link preview must not follow the cursor");
assert.equal(/clarifi-link-preview/.test(contentSource), false, "cursor-following link preview must be removed");
assert.ok(/shouldShowRiskIndicator\(result\)/.test(contentSource), "raw link flags must respect the final display gate");
assert.equal(/checkLink\(/.test(contentSource), false, "content script must not send link preflight checks");
assert.equal(/PRECLICK_CHECK|scoreLinkIntent|resolveShortLink|method:\s*"HEAD"/.test(backgroundSource), false, "background must not perform browser-side suspicious-link probing");
assert.equal(/setting-backend-url|setting-ai-endpoint|setting-safe-key|setting-user-token|btn-ai-scan/.test(popupSource), false, "public popup must not expose beta API/key/token fields");

console.log("Passed quiet hotfix regression tests.");
