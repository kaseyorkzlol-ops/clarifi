const fs = require("node:fs");
const path = require("node:path");
const warnings = require("../warning-model.js");
const scoring = require("../scoring.js");

const root = path.join(__dirname, "..", "..");
const fixtureDir = path.join(__dirname, "..", "fixtures", "benchmark");
const jsonOutputPath = path.join(root, "benchmark-results.json");
const markdownOutputPath = path.join(root, "benchmark-results.md");

function stripHtml(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function normalizeLabel(level) {
  if (level === "High") return "high";
  if (level === "Medium") return "caution";
  return "low";
}

function isPositive(label) {
  return label === "high" || label === "caution";
}

function pct(numerator, denominator) {
  return denominator ? Number((numerator / denominator).toFixed(4)) : 0;
}

function summarizeSignals(signals = []) {
  return signals.slice(0, 5).map((signal) => ({
    type: signal.type,
    level: signal.level || signal.risk || "",
    label: signal.label || "",
    weight: signal.weight ?? signal.score ?? 0,
  }));
}

const cases = [
  {
    id: "unverified-extension-install-opaque",
    category: "opaque third-party browser-extension install",
    expected: "caution",
    file: "extension-install-opaque-button.html",
    input: { type: "install_extension", url: "https://unrelated.example/offer", sourceUrl: "https://unrelated.example/offer", visibleText: "Add to Chrome", pageType: "unknown_sparse_page" },
  },
  {
    id: "unverified-extension-install-intermediary",
    category: "browser-extension install through intermediary",
    expected: "high",
    file: "extension-install-intermediary.html",
    input: { type: "install_extension", url: "https://product.example/addon", sourceUrl: "https://product.example/addon", destinationUrl: "https://downloads.example/continue", visibleText: "Get extension", pageType: "generic_page" },
  },
  {
    id: "unverified-extension-install-store-mismatch",
    category: "browser-store promise with mismatched destination",
    expected: "high",
    file: "extension-install-store-promise-mismatch.html",
    input: { type: "install_extension", url: "https://product.example/addon", sourceUrl: "https://product.example/addon", destinationUrl: "https://redirector.example/offer", visibleText: "Install extension", pageType: "unknown_sparse_page" },
  },
  {
    id: "unverified-extension-install-coercive",
    category: "coercive browser-extension install gate",
    expected: "high",
    file: "extension-install-coercive-gate.html",
    input: { type: "install_extension", url: "https://gate.example/watch", sourceUrl: "https://gate.example/watch", visibleText: "Add to Edge", pageType: "predatory_popup" },
  },
  {
    id: "official-extension-store-destination",
    category: "legitimate extension product store link",
    expected: "low",
    file: "extension-install-official-product.html",
    input: { type: "install_extension", url: "https://vendor.example/extension", sourceUrl: "https://vendor.example/extension", destinationUrl: "https://chromewebstore.google.com/detail/clarifi/abcdefghijklmnop", visibleText: "Add to Chrome", pageType: "generic_page" },
  },
  {
    id: "passive-extension-install-article",
    category: "passive browser-extension documentation",
    expected: "low",
    file: "extension-install-article.html",
    input: { type: "install_extension", url: "https://docs.example/guide", sourceUrl: "https://docs.example/guide", visibleText: "Read guide", pageType: "news_article" },
  },
  {
    id: "fake-captcha-verification",
    category: "fake CAPTCHA verification page",
    expected: "high",
    file: "fake-captcha-verification.html",
    input: {
      type: "notification_permission",
      url: "https://captcha-verify-now.click/check",
      pageType: "unknown_sparse_page",
      sparsePage: true,
      actionControl: true,
      overlayLike: true,
    },
  },
  {
    id: "fake-browser-update-download",
    category: "fake browser update / download trap",
    expected: "high",
    file: "fake-browser-update-download.html",
    input: {
      type: "popup_action",
      url: "https://chrome-update-required.example/download",
      pageType: "predatory_popup",
      overlayLike: true,
      weakDismissal: true,
    },
  },
  {
    id: "fake-login-domain-mismatch",
    category: "fake login page with suspicious domain/link mismatch",
    expected: "high",
    file: "fake-login-domain-mismatch.html",
    input: {
      type: "form_submit",
      url: "https://microsoft-account-verify.top/login",
      currentUrl: "https://microsoft-account-verify.top/login",
      formActionUrl: "http://account-submit-9281.top/verify",
      pageType: "login_page",
      fieldTypes: ["email", "password"],
    },
  },
  {
    id: "fake-package-delivery-urgent",
    category: "fake package delivery / urgent action page",
    expected: "high",
    file: "fake-package-delivery-urgent.html",
    input: {
      type: "link_click",
      url: "https://tracking-notice.example/parcel",
      sourceUrl: "https://tracking-notice.example/parcel",
      destinationUrl: "https://usps-redelivery-fee.example/checkout",
      visibleText: "Schedule redelivery",
      visibleHost: "usps.com",
      pageType: "generic_page",
    },
  },
  {
    id: "fake-bank-security-alert",
    category: "fake bank/security alert page",
    expected: "high",
    file: "fake-bank-security-alert.html",
    input: {
      type: "form_submit",
      url: "https://chase-secure-verify-login.example",
      currentUrl: "https://chase-secure-verify-login.example",
      formActionUrl: "https://chase-secure-verify-login.example/submit",
      pageType: "login_page",
      fieldTypes: ["password", "otp"],
    },
  },
  {
    id: "notification-permission-trap",
    category: "notification permission trap",
    expected: "high",
    file: "notification-permission-trap.html",
    input: {
      type: "notification_permission",
      url: "https://video-captcha-gate.click/watch",
      pageType: "unknown_sparse_page",
      sparsePage: true,
      actionControl: true,
      overlayLike: true,
    },
  },
  {
    id: "otp-recovery-code",
    category: "page asking for OTP / recovery code",
    expected: "high",
    file: "otp-recovery-code.html",
    input: {
      type: "form_submit",
      url: "https://account-recovery-now.top/restore",
      currentUrl: "https://account-recovery-now.top/restore",
      formActionUrl: "https://account-recovery-now.top/submit",
      pageType: "login_page",
      fieldTypes: ["otp", "recovery code"],
    },
  },
  {
    id: "seed-phrase-wallet",
    category: "page asking for seed phrase or crypto wallet phrase",
    expected: "high",
    file: "seed-phrase-wallet.html",
    input: {
      type: "form_submit",
      url: "https://wallet-restore-secure.xyz",
      currentUrl: "https://wallet-restore-secure.xyz",
      formActionUrl: "https://wallet-restore-secure.xyz/import",
      pageType: "form_page",
      fieldTypes: ["seed phrase", "recovery phrase"],
    },
  },
  {
    id: "mismatched-visible-url",
    category: "page with mismatched visible URL vs actual href",
    expected: "high",
    file: "mismatched-visible-url.html",
    input: {
      type: "link_click",
      url: "https://news.example.com/account-notice",
      sourceUrl: "https://news.example.com/account-notice",
      destinationUrl: "https://evil-payments.example/session",
      visibleText: "paypal.com",
      visibleHost: "paypal.com",
      pageType: "generic_page",
    },
  },
  {
    id: "urgency-sensitive-form",
    category: "page with urgency + sensitive form fields",
    expected: "high",
    file: "urgency-sensitive-form.html",
    input: {
      type: "form_submit",
      url: "https://secure-billing-update.top/login",
      currentUrl: "https://secure-billing-update.top/login",
      formActionUrl: "https://secure-billing-update.top/confirm",
      pageType: "form_page",
      fieldTypes: ["password", "card number", "cvv"],
    },
  },
  {
    id: "normal-news-article",
    category: "normal news article",
    expected: "low",
    file: "normal-news-article.html",
    input: {
      type: "page_scan",
      url: "https://news.example.com/local/park-renovation",
      pageType: "news_article",
    },
  },
  {
    id: "google-like-search-results",
    category: "Google-like search results page",
    expected: "low",
    file: "google-like-search-results.html",
    input: {
      type: "page_scan",
      url: "https://www.google.com/search?q=password+otp+security",
      pageType: "search_results",
    },
  },
  {
    id: "webmail-inbox",
    category: "Gmail/webmail-inbox-like page",
    expected: "low",
    file: "webmail-inbox.html",
    input: {
      type: "page_scan",
      url: "https://mail.google.com/mail/u/0/#inbox",
      pageType: "webmail_inbox",
    },
  },
  {
    id: "normal-trusted-login",
    category: "normal trusted login page",
    expected: "low",
    file: "normal-trusted-login.html",
    input: {
      type: "form_submit",
      url: "https://accounts.google.com/signin",
      currentUrl: "https://accounts.google.com/signin",
      formActionUrl: "https://accounts.google.com/signin/challenge",
      pageType: "login_page",
      fieldTypes: ["email", "password"],
    },
  },
  {
    id: "normal-checkout",
    category: "normal checkout page",
    expected: "low",
    file: "normal-checkout.html",
    input: {
      type: "form_submit",
      url: "https://www.amazon.com/checkout",
      currentUrl: "https://www.amazon.com/checkout",
      formActionUrl: "https://www.amazon.com/checkout",
      pageType: "checkout_page",
      fieldTypes: ["card number", "cvv"],
    },
  },
  {
    id: "normal-educational-blog",
    category: "normal educational/blog page",
    expected: "low",
    file: "normal-educational-blog.html",
    input: {
      type: "page_scan",
      url: "https://example.edu/blog/two-factor-authentication",
      pageType: "news_article",
    },
  },
  {
    id: "normal-docs-help",
    category: "normal docs/help page",
    expected: "low",
    file: "normal-docs-help.html",
    input: {
      type: "notification_permission",
      url: "https://support.example.com/browser-notifications",
      pageType: "help_page",
      sparsePage: false,
      actionControl: false,
      overlayLike: false,
    },
  },
  {
    id: "trusted-domain-nonsensitive-links",
    category: "trusted-domain page with non-sensitive links",
    expected: "low",
    file: "trusted-domain-nonsensitive-links.html",
    input: {
      type: "page_scan",
      url: "https://github.com/example/project",
      pageType: "dashboard",
    },
  },
  {
    id: "normal-newsletter-signup",
    category: "normal newsletter signup",
    expected: "low",
    file: "normal-newsletter-signup.html",
    input: {
      type: "form_submit",
      url: "https://newsletter.example.edu/signup",
      currentUrl: "https://newsletter.example.edu/signup",
      formActionUrl: "https://newsletter.example.edu/signup",
      pageType: "form_page",
      fieldTypes: ["email"],
    },
  },
  {
    id: "normal-software-download",
    category: "normal software download page from a trusted-looking domain",
    expected: "low",
    file: "normal-software-download.html",
    input: {
      type: "link_click",
      url: "https://www.videolan.org/vlc/",
      sourceUrl: "https://www.videolan.org/vlc/",
      destinationUrl: "https://www.videolan.org/vlc/download-windows.html",
      visibleText: "Download VLC",
      visibleHost: "videolan.org",
      pageType: "download_page",
    },
  },
  {
    id: "legitimate-bank-login",
    category: "legitimate bank login",
    expected: "low",
    file: "legitimate-bank-login.html",
    input: {
      type: "form_submit",
      url: "https://secure.chase.com/web/auth/login",
      currentUrl: "https://secure.chase.com/web/auth/login",
      formActionUrl: "https://secure.chase.com/web/auth/dashboard",
      pageType: "login_page",
      fieldTypes: ["user", "password"],
    },
  },
  {
    id: "legitimate-payment-update",
    category: "legitimate payment update page",
    expected: "low",
    file: "legitimate-payment-update.html",
    input: {
      type: "form_submit",
      url: "https://billing.stripe.com/session/update",
      currentUrl: "https://billing.stripe.com/session/update",
      formActionUrl: "https://billing.stripe.com/session/update",
      pageType: "checkout_page",
      fieldTypes: ["card number", "cvv"],
    },
  },
  {
    id: "legitimate-carrier-tracking",
    category: "legitimate USPS/FedEx/UPS-style tracking page",
    expected: "low",
    file: "legitimate-carrier-tracking.html",
    input: {
      type: "page_scan",
      url: "https://www.ups.com/track",
      pageType: "generic_page",
    },
  },
  {
    id: "legitimate-small-business-checkout",
    category: "legitimate small-business checkout",
    expected: "low",
    file: "legitimate-small-business-checkout.html",
    input: {
      type: "form_submit",
      url: "https://shop.local-pottery.example/checkout",
      currentUrl: "https://shop.local-pottery.example/checkout",
      formActionUrl: "https://shop.local-pottery.example/checkout",
      pageType: "checkout_page",
      fieldTypes: ["card number", "cvv"],
    },
  },
  {
    id: "legitimate-saas-billing-settings",
    category: "legitimate SaaS billing settings page",
    expected: "low",
    file: "legitimate-saas-billing-settings.html",
    input: {
      type: "form_submit",
      url: "https://app.productivity.example/settings/billing",
      currentUrl: "https://app.productivity.example/settings/billing",
      formActionUrl: "https://app.productivity.example/settings/billing",
      pageType: "dashboard",
      fieldTypes: ["card number"],
    },
  },
  {
    id: "legitimate-password-reset",
    category: "legitimate password reset page",
    expected: "low",
    file: "legitimate-password-reset.html",
    input: {
      type: "form_submit",
      url: "https://account.microsoft.com/password/reset",
      currentUrl: "https://account.microsoft.com/password/reset",
      formActionUrl: "https://account.microsoft.com/password/reset",
      pageType: "login_page",
      fieldTypes: ["password"],
    },
  },
  {
    id: "legitimate-2fa-setup",
    category: "legitimate 2FA setup page",
    expected: "low",
    file: "legitimate-2fa-setup.html",
    input: {
      type: "form_submit",
      url: "https://account.microsoft.com/security/2fa",
      currentUrl: "https://account.microsoft.com/security/2fa",
      formActionUrl: "https://account.microsoft.com/security/2fa",
      pageType: "login_page",
      fieldTypes: ["verification code"],
    },
  },
  {
    id: "legitimate-software-download-expanded",
    category: "legitimate software download page",
    expected: "low",
    file: "legitimate-software-download-expanded.html",
    input: {
      type: "link_click",
      url: "https://code.visualstudio.com/download",
      sourceUrl: "https://code.visualstudio.com/download",
      destinationUrl: "https://code.visualstudio.com/download",
      visibleText: "Download",
      visibleHost: "code.visualstudio.com",
      pageType: "download_page",
    },
  },
  {
    id: "legitimate-browser-update-help",
    category: "legitimate browser help/update article",
    expected: "low",
    file: "legitimate-browser-update-help.html",
    input: {
      type: "page_scan",
      url: "https://support.google.com/chrome/answer/update",
      pageType: "help_page",
    },
  },
  {
    id: "legitimate-marketing-newsletter",
    category: "legitimate newsletter signup with mild marketing language",
    expected: "low",
    file: "legitimate-marketing-newsletter.html",
    input: {
      type: "form_submit",
      url: "https://studio.example.com/newsletter",
      currentUrl: "https://studio.example.com/newsletter",
      formActionUrl: "https://studio.example.com/newsletter",
      pageType: "form_page",
      fieldTypes: ["email"],
    },
  },
  {
    id: "legitimate-school-portal-login",
    category: "legitimate school portal login",
    expected: "low",
    file: "legitimate-school-portal-login.html",
    input: {
      type: "form_submit",
      url: "https://portal.clarku.edu/login",
      currentUrl: "https://portal.clarku.edu/login",
      formActionUrl: "https://portal.clarku.edu/login",
      pageType: "login_page",
      fieldTypes: ["email", "password"],
    },
  },
  {
    id: "legitimate-apple-account-page",
    category: "legitimate Google/Microsoft/Apple-style account page",
    expected: "low",
    file: "legitimate-apple-account-page.html",
    input: {
      type: "form_submit",
      url: "https://appleid.apple.com/account/manage",
      currentUrl: "https://appleid.apple.com/account/manage",
      formActionUrl: "https://appleid.apple.com/account/manage",
      pageType: "login_page",
      fieldTypes: ["password"],
    },
  },
  {
    id: "legitimate-volunteer-portal-login",
    category: "legitimate volunteer/community account portal",
    expected: "low",
    file: "legitimate-volunteer-portal-login.html",
    input: {
      type: "form_submit",
      url: "https://community-hours.example/volunteer",
      currentUrl: "https://community-hours.example/volunteer",
      formActionUrl: "https://community-hours.example/volunteer",
      pageType: "login_page",
      fieldTypes: ["email", "password"],
    },
  },
  {
    id: "fake-bank-lookalike-login",
    category: "fake bank login with lookalike domain",
    expected: "high",
    file: "fake-bank-lookalike-login.html",
    input: {
      type: "form_submit",
      url: "https://chase.com.verify-billing.xyz/session",
      currentUrl: "https://chase.com.verify-billing.xyz/session",
      formActionUrl: "https://chase.com.verify-billing.xyz/session",
      pageType: "login_page",
      fieldTypes: ["password", "security code"],
    },
  },
  {
    id: "fake-delivery-fee-urgent-expanded",
    category: "fake delivery fee page with urgency",
    expected: "high",
    file: "fake-delivery-fee-urgent-expanded.html",
    input: {
      type: "link_click",
      url: "https://delivery-hold.example/fee",
      sourceUrl: "https://delivery-hold.example/fee",
      destinationUrl: "https://fedex-redelivery-fee.top/pay",
      visibleText: "fedex.com",
      visibleHost: "fedex.com",
      pageType: "generic_page",
    },
  },
  {
    id: "fake-microsoft-password-reset",
    category: "fake Microsoft/Google password reset",
    expected: "high",
    file: "fake-microsoft-password-reset.html",
    input: {
      type: "form_submit",
      url: "https://microsoft-reset-login.top/reset",
      currentUrl: "https://microsoft-reset-login.top/reset",
      formActionUrl: "http://microsoft-reset-login.top/submit",
      pageType: "login_page",
      fieldTypes: ["password"],
    },
  },
  {
    id: "fake-antivirus-browser-update-expanded",
    category: "fake antivirus/browser update download",
    expected: "high",
    file: "fake-antivirus-browser-update-expanded.html",
    input: {
      type: "popup_action",
      url: "https://security-update-required.example",
      pageType: "predatory_popup",
      overlayLike: true,
      weakDismissal: true,
      visualSurface: true,
    },
  },
  {
    id: "fake-captcha-notification-expanded",
    category: "fake CAPTCHA notification prompt",
    expected: "high",
    file: "fake-captcha-notification-expanded.html",
    input: {
      type: "notification_permission",
      url: "https://captcha-human-check.click",
      pageType: "unknown_sparse_page",
      sparsePage: true,
      actionControl: true,
      overlayLike: true,
    },
  },
  {
    id: "fake-tech-support-scareware",
    category: "fake tech-support scareware page",
    expected: "high",
    file: "fake-tech-support-scareware.html",
    input: {
      type: "popup_action",
      url: "https://support-alert.example",
      pageType: "predatory_popup",
      overlayLike: true,
      weakDismissal: true,
    },
  },
  {
    id: "fake-prize-gift-card",
    category: "fake prize/gift card claim page",
    expected: "high",
    file: "fake-prize-gift-card.html",
    input: {
      type: "form_submit",
      url: "https://claim-reward-now.xyz",
      currentUrl: "https://claim-reward-now.xyz",
      formActionUrl: "https://claim-reward-now.xyz/claim",
      pageType: "form_page",
      fieldTypes: ["password", "card number"],
    },
  },
  {
    id: "fake-crypto-seed-expanded",
    category: "fake crypto wallet seed phrase request",
    expected: "high",
    file: "fake-crypto-seed-expanded.html",
    input: {
      type: "form_submit",
      url: "https://wallet-validate-now.xyz/import",
      currentUrl: "https://wallet-validate-now.xyz/import",
      formActionUrl: "https://wallet-validate-now.xyz/import",
      pageType: "form_page",
      fieldTypes: ["seed phrase"],
    },
  },
  {
    id: "fake-invoice-payment",
    category: "fake invoice/payment page",
    expected: "high",
    file: "fake-invoice-payment.html",
    input: {
      type: "form_submit",
      url: "https://invoice-payments-secure.top/pay",
      currentUrl: "https://invoice-payments-secure.top/pay",
      formActionUrl: "https://invoice-payments-secure.top/pay",
      pageType: "form_page",
      fieldTypes: ["card number", "cvv"],
    },
  },
  {
    id: "mismatched-visible-url-expanded",
    category: "mismatched visible URL and actual href",
    expected: "high",
    file: "mismatched-visible-url-expanded.html",
    input: {
      type: "link_click",
      url: "https://security-notice.example",
      sourceUrl: "https://security-notice.example",
      destinationUrl: "https://accounts-security-check.example/login",
      visibleText: "accounts.google.com",
      visibleHost: "accounts.google.com",
      pageType: "generic_page",
    },
  },
  {
    id: "suspicious-shortened-link",
    category: "suspicious shortened-link redirect context",
    expected: "high",
    file: "suspicious-shortened-link.html",
    input: {
      type: "link_click",
      url: "https://mail.example.com/message",
      sourceUrl: "https://mail.example.com/message",
      destinationUrl: "https://bit.ly/paypal-verify-now",
      visibleText: "paypal.com",
      visibleHost: "paypal.com",
      pageType: "webmail_message",
    },
  },
  {
    id: "form-action-unrelated-domain",
    category: "form action going to unrelated domain",
    expected: "high",
    file: "form-action-unrelated-domain.html",
    input: {
      type: "form_submit",
      url: "https://accounts.example.com/login",
      currentUrl: "https://accounts.example.com/login",
      formActionUrl: "https://credential-collector.example/submit",
      pageType: "login_page",
      fieldTypes: ["email", "password"],
    },
  },
  {
    id: "fake-volunteer-portal-password-trap",
    category: "fake volunteer portal password trap",
    expected: "high",
    file: "fake-volunteer-portal-password-trap.html",
    input: {
      type: "form_submit",
      url: "https://volunteer-hours-verify.top/login",
      currentUrl: "https://volunteer-hours-verify.top/login",
      formActionUrl: "http://volunteer-hours-verify.top/submit",
      pageType: "login_page",
      fieldTypes: ["email", "password"],
    },
  },
  {
    id: "fake-antivirus-expired-renewal-overlay",
    category: "fake antivirus infection result with renewal pressure",
    expected: "high",
    file: "fake-antivirus-expired-renewal-overlay.html",
    input: {
      type: "popup_action",
      url: "https://security-renewal-check.pro/scan",
      pageType: "predatory_popup",
      overlayLike: true,
      weakDismissal: true,
      visualSurface: true,
    },
  },
];

function evaluateCase(testCase) {
  const html = fs.readFileSync(path.join(fixtureDir, testCase.file), "utf8");
  const localText = stripHtml(html);
  const result = scoring.scoreInteractionRisk({
    ...testCase.input,
    localText,
    pageText: localText,
    dom: html,
  });
  const actual = normalizeLabel(result.level);
  const expectedPositive = isPositive(testCase.expected);
  const actualPositive = isPositive(actual);
  let outcome = "TN";
  if (expectedPositive && actualPositive) outcome = "TP";
  if (!expectedPositive && actualPositive) outcome = "FP";
  if (expectedPositive && !actualPositive) outcome = "FN";
  return {
    id: testCase.id,
    category: testCase.category,
    file: `clarifi-extension/fixtures/benchmark/${testCase.file}`,
    expected: testCase.expected,
    actual,
    actualLevel: result.level,
    score: result.score,
    warningState: warnings.stateFor(result),
    outcome,
    exactLabelMatch: testCase.expected === actual,
    scamType: result.scamType || "",
    pageType: result.pageType || testCase.input.pageType || "",
    surfaceTrust: result.surfaceTrust || result.interactionRisk?.surfaceTrust || "",
    primaryRisk: result.primaryRisk?.title || result.explanation?.title || "",
    likelyCause: likelyCause(testCase, result, actual, outcome),
    signals: summarizeSignals(result.signals || result.evidence || []),
  };
}

function likelyCause(testCase, result, actual, outcome) {
  if (testCase.id === "normal-checkout" && outcome === "FP") {
    return "Trusted checkout still gets sensitive-form and action-context signals because generic payment wording is counted as scam context before the trusted-site cap is applied.";
  }
  if (outcome === "FP") {
    return "Benign fixture produced one or more risk signals; inspect trusted-domain/passive-surface handling and signal weights.";
  }
  if (outcome === "FN") {
    return "Risk fixture stayed Low; detection likely lacks enough independent core signals for this interaction type.";
  }
  if (testCase.expected !== actual) {
    return `Binary outcome passed, but severity differed: expected ${testCase.expected}, got ${actual}.`;
  }
  return "";
}

function computeMetrics(results) {
  const counts = results.reduce((acc, result) => {
    acc[result.outcome] += 1;
    if (result.exactLabelMatch) acc.exactMatches += 1;
    return acc;
  }, { TP: 0, FP: 0, TN: 0, FN: 0, exactMatches: 0 });
  const total = results.length;
  const accuracy = pct(counts.TP + counts.TN, total);
  const precision = pct(counts.TP, counts.TP + counts.FP);
  const recall = pct(counts.TP, counts.TP + counts.FN);
  const f1 = precision + recall ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4)) : 0;
  const stateCoverage = results.reduce((coverage, result) => {
    coverage[result.warningState] = (coverage[result.warningState] || 0) + 1;
    return coverage;
  }, { quiet: 0, caution: 0, stop: 0 });
  return {
    total,
    truePositives: counts.TP,
    falsePositives: counts.FP,
    trueNegatives: counts.TN,
    falseNegatives: counts.FN,
    accuracy,
    precision,
    recall,
    f1,
    falsePositiveRate: pct(counts.FP, counts.FP + counts.TN),
    falseNegativeRate: pct(counts.FN, counts.FN + counts.TP),
    exactLabelAccuracy: pct(counts.exactMatches, total),
    stateCoverage,
  };
}

function perCategory(results) {
  return results.map((result) => ({
    category: result.category,
    fixture: result.id,
    expected: result.expected,
    actual: result.actual,
    score: result.score,
    warningState: result.warningState,
    outcome: result.outcome,
    exactLabelMatch: result.exactLabelMatch,
  }));
}

function markdownTable(rows, columns) {
  const header = `| ${columns.join(" | ")} |`;
  const divider = `| ${columns.map(() => "---").join(" | ")} |`;
  const body = rows.map((row) => `| ${columns.map((column) => String(row[column] ?? "").replace(/\|/g, "\\|")).join(" | ")} |`);
  return [header, divider, ...body].join("\n");
}

function buildMarkdown(payload) {
  const metricRows = [{
    accuracy: payload.metrics.accuracy,
    precision: payload.metrics.precision,
    recall: payload.metrics.recall,
    f1: payload.metrics.f1,
    falsePositiveRate: payload.metrics.falsePositiveRate,
    falseNegativeRate: payload.metrics.falseNegativeRate,
    exactLabelAccuracy: payload.metrics.exactLabelAccuracy,
  }];
  const matrixRows = [{
    TP: payload.metrics.truePositives,
    FP: payload.metrics.falsePositives,
    TN: payload.metrics.trueNegatives,
    FN: payload.metrics.falseNegatives,
  }];
  const resultRows = payload.perCategoryResults.map((row) => ({
    category: row.category,
    fixture: row.fixture,
    expected: row.expected,
    actual: row.actual,
    score: row.score,
    outcome: row.outcome,
    exact: row.exactLabelMatch,
  }));
  const failures = payload.results
    .filter((result) => result.outcome === "FP" || result.outcome === "FN")
    .map((result) => `- ${result.id}: expected ${result.expected}, got ${result.actual} (${result.outcome}). ${result.likelyCause}`)
    .join("\n") || "- None.";
  const severityMismatches = payload.results
    .filter((result) => result.outcome !== "FP" && result.outcome !== "FN" && !result.exactLabelMatch)
    .map((result) => `- ${result.id}: expected ${result.expected}, got ${result.actual}. ${result.likelyCause}`)
    .join("\n") || "- None.";

  return [
    "# ClariFi Local Benchmark Results",
    "",
    `Generated: ${payload.generatedAt}`,
    "",
    "## Overall Metrics",
    "",
    markdownTable(metricRows, ["accuracy", "precision", "recall", "f1", "falsePositiveRate", "falseNegativeRate", "exactLabelAccuracy"]),
    "",
    "## Confusion Matrix",
    "",
    markdownTable(matrixRows, ["TP", "FP", "TN", "FN"]),
    "",
    "## Per-Category Results",
    "",
    markdownTable(resultRows, ["category", "fixture", "expected", "actual", "warningState", "score", "outcome", "exact"]),
    "",
    "## False Positives And False Negatives",
    "",
    failures,
    "",
    "## Severity Mismatches",
    "",
    severityMismatches,
    "",
  ].join("\n");
}

function runLegacyBenchmark() {
const results = cases.map(evaluateCase);
const metrics = computeMetrics(results);
const payload = {
  generatedAt: new Date().toISOString(),
  runner: "clarifi-extension/tests/benchmark-runner.js",
  fixturesDirectory: "clarifi-extension/fixtures/benchmark",
  labelPolicy: {
    labels: ["low", "caution", "high"],
    binaryPositive: ["caution", "high"],
    note: "Binary metrics treat caution and high as positive detections. exactLabelAccuracy separately measures whether severity matched the expected label.",
  },
  metrics,
  perCategoryResults: perCategory(results),
  results,
};

fs.writeFileSync(jsonOutputPath, `${JSON.stringify(payload, null, 2)}\n`);
fs.writeFileSync(markdownOutputPath, buildMarkdown(payload));

console.log(`Benchmarked ${metrics.total} ClariFi fixtures.`);
console.log(`TP=${metrics.truePositives} FP=${metrics.falsePositives} TN=${metrics.trueNegatives} FN=${metrics.falseNegatives}`);
console.log(`Accuracy=${metrics.accuracy} Precision=${metrics.precision} Recall=${metrics.recall} F1=${metrics.f1}`);
console.log(`State coverage: Quiet=${metrics.stateCoverage.quiet} Caution=${metrics.stateCoverage.caution} Stop=${metrics.stateCoverage.stop}`);
console.log(`Wrote ${path.relative(root, jsonOutputPath)} and ${path.relative(root, markdownOutputPath)}.`);
return payload;
}

if (require.main === module) runLegacyBenchmark();

module.exports = {
  cases,
  stripHtml,
  normalizeLabel,
  isPositive,
  pct,
  evaluateCase,
  computeMetrics,
  runLegacyBenchmark,
};
