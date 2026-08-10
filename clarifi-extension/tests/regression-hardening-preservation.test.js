const assert = require("node:assert/strict");
const scoring = require("../scoring.js");

function assertQuiet(name, result) {
  assert.equal(result.level, "Low", `${name}: expected Low, got ${result.level} (${result.score})`);
  assert.equal(scoring.shouldShowUserWarning(result), false, `${name}: should not show a warning`);
  assert.equal(scoring.shouldShowBlockingModal(result), false, `${name}: should not block`);
  assert.notEqual(result.scamType, "phishing login", `${name}: should not use scary phishing label`);
  assert.notEqual(result.scamType, "interaction caution", `${name}: should not use scary caution label`);
}

function assertWarns(name, result) {
  assert.equal(scoring.shouldShowUserWarning(result), true, `${name}: should show a warning`);
  assert.ok(["Medium", "High"].includes(result.level), `${name}: expected Medium/High, got ${result.level} (${result.score})`);
}

function assertBlocks(name, result) {
  assertWarns(name, result);
  assert.equal(scoring.shouldShowBlockingModal(result), true, `${name}: should block`);
}

function assertConsistent(name, result) {
  const warnsOrBlocks = scoring.shouldShowUserWarning(result) || scoring.shouldShowBlockingModal(result);
  assert.ok(result.level !== "High" || warnsOrBlocks, `${name}: High result must not be warning-suppressed`);
}

function assertNoBrandSignal(name, result, brandName) {
  assert.ok(
    !result.signals.some((signal) =>
      signal.type === "brand-impersonation" &&
      (!brandName || signal.label.toLowerCase().includes(brandName.toLowerCase()))
    ),
    `${name}: should not include ${brandName || "brand"} impersonation signal`
  );
}

[
  ["PayPal lookalike", "https://paypa1-security-login.xyz", "Sign in to continue."],
  ["Microsoft lookalike", "https://rnicrosoft-account-verify.com", "Secure account verification."],
  ["Google lookalike", "https://g00gle-security-check.net", "Secure account verification."],
  ["Apple lookalike", "https://appld-id-login.com", "Sign in to continue."],
].forEach(([name, url, text]) => {
  const result = scoring.scorePage({ url, pageText: text, dom: "<form><input type=\"password\"></form>" });
  assertWarns(name, result);
  assert.ok(result.signals.some((signal) => signal.type === "brand-impersonation"), `${name}: expected brand impersonation signal`);
  assertConsistent(name, result);
});

[
  ["secure SSA", "https://secure.ssa.gov", "Social Security sign in account benefits", "Visa"],
  ["USCIS account", "https://my.uscis.gov", "USCIS account login case status", "USPS"],
  ["SSA account", "https://www.ssa.gov/myaccount/", "Social Security account benefits", ""],
  ["IRS payments", "https://www.irs.gov/payments", "IRS payments tax account", ""],
  ["USA.gov", "https://www.usa.gov/", "Official government services", ""],
  ["edu portal", "https://portal.example.edu", "Student portal login dashboard", ""],
  ["gov service", "https://login.example.gov/service", "Government service login account", ""],
  ["productivity app", "https://app.productivity.example/settings/billing", "Billing settings update card number", "Apple"],
].forEach(([name, url, text, brandName]) => {
  const result = scoring.scorePage({ url, pageText: text, dom: "<main></main>" });
  assertQuiet(name, result);
  assertNoBrandSignal(name, result, brandName);
});

[
  ["Visa substitution", "https://v1sa-secure-login.com", "Sign in to continue."],
  ["Visa exact bait", "https://visa-account-verify.net", "Secure account verification."],
  ["USPS delivery bait", "https://usps-delivery-redelivery-fee.com", "Pay the redelivery fee."],
  ["IRS refund bait", "https://irs-refund-login.com", "Sign in to claim your refund."],
  ["SSA benefits bait", "https://ssa-benefits-verify.com", "Verify benefits account."],
].forEach(([name, url, text]) => {
  const result = scoring.scorePage({ url, pageText: text, dom: "<form><input type=\"password\"></form>" });
  assertWarns(name, result);
  assert.ok(result.signals.some((signal) => signal.type === "brand-impersonation"), `${name}: expected brand impersonation signal`);
});

[
  ["PayPal official", "https://paypal.com/login", "PayPal account login password"],
  ["Microsoft official", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", "Microsoft account sign in password"],
  ["Google official", "https://accounts.google.com/signin", "Google account sign in password"],
].forEach(([name, url, text]) => {
  assertQuiet(name, scoring.scoreSensitiveAction({ currentUrl: url, formText: text, fieldTypes: ["password"] }));
});

[
  ["Google login", "https://accounts.google.com/signin", "Google account login password", ["password"]],
  ["Microsoft login", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", "Microsoft account login password", ["password"]],
  ["Okta school login", "https://example.okta.com/login", "Okta school login password", ["password"]],
  ["edu login", "https://id.example.edu/login", "University student portal login password", ["password"]],
  ["edu billing", "https://pay.example.edu/tuition", "Tuition billing financial aid payment card number cvv", ["card number", "cvv"]],
  ["edu password reset", "https://id.example.edu/password-reset", "University password reset password", ["password"]],
  ["gov login", "https://login.example.gov/service", "Government service login password", ["password"]],
  ["Canvas login", "https://school.instructure.com/login/canvas", "Canvas school login password", ["password"]],
  ["Blackboard login", "https://school.blackboard.com/login", "Blackboard school login password", ["password"]],
  ["Moodle login", "https://school.moodlecloud.com/login", "Moodle school login password", ["password"]],
  ["Clever login", "https://clever.com/oauth/authorize", "Clever student login password", ["password"]],
  ["ClassLink login", "https://launchpad.classlink.com/signin", "ClassLink student login password", ["password"]],
  ["PowerSchool login", "https://powerschool.com/sign-in", "PowerSchool parent student login password", ["password"]],
  ["UMD login", "https://identity.umd.edu/login", "University of Maryland identity login password", ["password"]],
  ["UMBC login", "https://umbc.edu/login", "UMBC campus login password", ["password"]],
  ["Harvard login", "https://harvard.edu/login", "Harvard account login password", ["password"]],
  ["Penn State login", "https://psu.edu/login", "Penn State account login password", ["password"]],
  ["HCPSS login", "https://hcpss.me/login", "HCPSS student login password", ["password"]],
  ["Stripe billing", "https://stripe.com/billing", "Stripe billing account security card number cvv", ["card number", "cvv"]],
  ["Visa account", "https://usa.visa.com/support.html", "Visa account billing security", []],
  ["McAfee account", "https://mcafee.com/my-account.html", "McAfee account dashboard security billing", []],
].forEach(([name, url, text, fields]) => {
  const result = fields.length
    ? scoring.scoreSensitiveAction({ currentUrl: url, formText: text, fieldTypes: fields })
    : scoring.scorePage({ url, pageText: text, dom: "<main></main>" });
  assertQuiet(name, result);
  assertConsistent(name, result);
});

[
  ["edu fake CAPTCHA", scoring.scorePage({
    url: "https://example.edu/check",
    pageText: "Click Allow to verify you are not a robot and continue.",
    dom: "<main role=\"dialog\"><button>Allow</button></main>",
  })],
  ["gov fake CAPTCHA", scoring.scorePage({
    url: "https://example.gov/check",
    pageText: "Click Allow to verify you are not a robot and continue.",
    dom: "<main role=\"dialog\"><button>Allow</button></main>",
  })],
  ["edu fake browser update", scoring.scorePredatoryPopup({
    localText: "Browser is out of date. Download this required browser update now to continue.",
    overlayLike: true,
    weakDismissal: true,
    visualSurface: true,
    pageType: "predatory_popup",
  })],
  ["edu remote support scareware", scoring.scorePredatoryPopup({
    localText: "Windows Defender Security Alert. Your computer has been blocked. Do not close this page. Call Microsoft Support immediately at 1-888-555-0199 to unlock your computer.",
    overlayLike: true,
    weakDismissal: true,
    visualSurface: true,
    pageType: "predatory_popup",
  })],
  ["school lookalike domain", scoring.scoreSensitiveAction({
    currentUrl: "https://school-login-security.xyz",
    formText: "School district student login password verify account immediately.",
    fieldTypes: ["password"],
  })],
  ["Harvard lookalike", scoring.scoreSensitiveAction({
    currentUrl: "https://harvard-login-security.xyz",
    formText: "Sign in to continue.",
    fieldTypes: ["password"],
  })],
  ["UMD lookalike", scoring.scoreSensitiveAction({
    currentUrl: "https://umd-portal-verify.net",
    formText: "Secure account verification.",
    fieldTypes: ["password"],
  })],
  ["Penn State lookalike", scoring.scoreSensitiveAction({
    currentUrl: "https://pennstate-account-login.com",
    formText: "Sign in to continue.",
    fieldTypes: ["password"],
  })],
].forEach(([name, result]) => {
  assertWarns(name, result);
  assertConsistent(name, result);
});

assertQuiet("resume contact phone", scoring.scorePredatoryPopup({
  localText: "Kase Chang | Ellicott City, MD | (443) 558-6113 | kasechang1@gmail.com | LinkedIn | GitHub | Education Technical Projects Experience Founder Lead Developer.",
  overlayLike: true,
  visualSurface: true,
  pageType: "generic_page",
}));

assertQuiet("legitimate support contact page", scoring.scorePredatoryPopup({
  localText: "Fictional software support center. Contact support at 1-555-010-2020 for account and billing help.",
  overlayLike: false,
  visualSurface: false,
  pageType: "support_page",
}));

assertBlocks("real tech support scareware phone", scoring.scorePredatoryPopup({
  localText: "Windows Defender Security Alert. Your computer has been blocked. Do not close this page. Call Microsoft Support immediately at 1-888-555-0199 to unlock your computer.",
  overlayLike: true,
  visualSurface: true,
  pageType: "predatory_popup",
}));

assert.equal(scoring.shouldPreserveNativeClick({ button: 0, ctrlKey: true }), false, "risky Ctrl-click destinations must be scored");
assert.equal(scoring.shouldPreserveNativeClick({ button: 1 }), false, "risky middle-click destinations must be scored");
assert.equal(scoring.shouldPreserveNativeClick({ button: 0, shiftKey: true }), false, "risky Shift-click destinations must be scored");
assert.equal(scoring.shouldPreserveNativeClick({ button: 2 }), true, "right-click context menus must remain browser-native");

assertQuiet("normal shortener link", scoring.scoreLink({
  url: "https://bit.ly/class-notes",
  visibleText: "Class notes",
  localContext: "Normal classroom resources and article notes.",
  sourceUrl: "https://school.edu/class",
}));

assertBlocks("shortener with urgent credential context", scoring.scoreLink({
  url: "https://bit.ly/verify-now",
  visibleText: "Verify account",
  localContext: "Urgent account suspended. Verify your password now.",
  sourceUrl: "https://mail.google.com",
}));

[
  scoring.scoreSensitiveAction({ currentUrl: "https://example.okta.com/login", formText: "Okta school login password", fieldTypes: ["password"] }),
  scoring.scoreSensitiveAction({ currentUrl: "https://hcpss.me/login", formText: "HCPSS student login password", fieldTypes: ["password"] }),
  scoring.scorePage({ url: "https://portal.example.edu", pageText: "Student portal dashboard billing account security", dom: "<main></main>" }),
  scoring.scoreLink({ url: "https://bit.ly/class-notes", visibleText: "Class notes", localContext: "Normal article context.", sourceUrl: "https://school.edu" }),
  scoring.scoreSignals([
    scoring.makeSignal("interaction-context", "Medium", 20, "Generic account context", "Account security billing portal context.", { category: "context", source: "Test" }),
    scoring.makeSignal("url", "Medium", 16, "High-risk TLD", "Suspicious TLD only.", { category: "url", source: "Test" }),
  ], { url: "https://example.xyz/login", pageText: "Generic account portal", pageType: "generic_page" }),
].forEach((result, index) => assertConsistent(`score consistency sample ${index + 1}`, result));

console.log("Passed ClariFi hardening-preservation regression assertions.");
