const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const scoring = require("../scoring.js");
const blocklist = require("../blocklist-policy.js");
const features = require("../feature-flags.js");
const warnings = require("../warning-model.js");

const extensionDir = path.join(__dirname, "..");
const contentSource = fs.readFileSync(path.join(extensionDir, "content.js"), "utf8");
const backgroundSource = fs.readFileSync(path.join(extensionDir, "background.js"), "utf8");

function backgroundHarness(storageData = {}) {
  let listener = null;
  let lastFetchUrl = "";
  const savedStorage = {};
  const context = {
    console,
    URL,
    Date,
    Math,
    crypto: { randomUUID: () => "test-client-id" },
    importScripts() {},
    fetch: async (url) => {
      lastFetchUrl = String(url);
      return { ok: true, json: async () => ({ threats: [] }) };
    },
    chrome: {
      runtime: {
        getURL: (resource = "") => `chrome-extension://clarifi-test/${resource}`,
        getManifest: () => ({ update_url: "https://clients2.google.com/service/update2/crx" }),
        onMessage: { addListener: (fn) => { listener = fn; } },
        onInstalled: { addListener() {} },
        onStartup: { addListener() {} },
      },
      storage: {
        local: {
          get: (keys, cb) => {
            const requested = Array.isArray(keys) ? keys : Object.keys(keys || {});
            cb(Object.fromEntries(requested.map((key) => [key, storageData[key]])));
          },
          set: (values, cb) => {
            Object.assign(savedStorage, values);
            Object.assign(storageData, values);
            cb?.();
          },
          setAccessLevel: () => Promise.resolve(),
        },
        session: {
          get: (_key, cb) => cb({}),
          set: (_values, cb) => cb?.(),
          remove: (_key, cb) => cb?.(),
        },
      },
      tabs: {
        query: (_query, cb) => cb([{ id: 1, url: "https://example.com/" }]),
        sendMessage() {},
        create() {},
        onUpdated: { addListener() {} },
        onRemoved: { addListener() {} },
      },
      action: {
        setBadgeBackgroundColor() {},
        setBadgeText() {},
      },
    },
    ClariFiScoring: {
      dedupeSignals: (signals) => signals,
      scoreInteractionRisk: () => ({ score: 0, level: "Low", signals: [], interactionRisk: {} }),
      isPassivePageType: () => false,
      isCoreRiskSignal: () => false,
      shouldIntervenePage: () => false,
    },
    ClariFiFeatures: features,
    ClariFiWarnings: warnings,
    ClariFiBlocklist: {
      compileBlocklist: () => ({}),
      findMatch: () => null,
    },
  };
  vm.createContext(context);
  vm.runInContext(backgroundSource, context);
  return {
    context,
    listener,
    savedStorage,
    get lastFetchUrl() {
      return lastFetchUrl;
    },
  };
}

function sendMessage(harness, msg, sender) {
  return new Promise((resolve) => {
    const returned = harness.listener(msg, sender, resolve);
    if (returned === false) setImmediate(() => resolve(undefined));
  });
}

(async () => {
  const uiFunction = contentSource.match(/function isClariFiUiElement[\s\S]*?function isDemoOrExampleElement/)[0];
  assert.ok(contentSource.includes("const CLARIFI_OWNER_ATTR = \"data-clarifi-owner\""), "content script should define a private ownership attribute");
  assert.ok(contentSource.includes("const CLARIFI_UI_TOKEN"), "content script should generate a runtime ownership token");
  assert.ok(contentSource.includes("const CLARIFI_OWNER_TOKEN_ATTR = \"data-clarifi-owner-token\""), "flag cleanup should use an ownership-token attribute");
  assert.ok(contentSource.includes("const CLARIFI_FLAG_ATTR = \"data-clarifi-flag\""), "flag cleanup should use an explicit ClariFi flag attribute");
  assert.ok(contentSource.includes("[${CLARIFI_OWNER_TOKEN_ATTR}=\"${CSS.escape(CLARIFI_UI_TOKEN)}\"][${CLARIFI_FLAG_ATTR}]"), "clearFlags must only target token-owned ClariFi flags");
  assert.equal(/querySelectorAll\(["'`]\.clarifi-flagged/.test(contentSource), false, "cleanup must not select generic .clarifi-flagged classes");
  assert.equal(/querySelectorAll\(["'`]\.clarifi-risk-low/.test(contentSource), false, "preference refresh must not select website-owned risk classes");
  assert.ok(contentSource.includes("const owned = `[${CLARIFI_OWNER_ATTR}"), "injected UI CSS must be scoped to the runtime owner token");
  assert.ok(contentSource.includes("const flagged = `[${CLARIFI_OWNER_TOKEN_ATTR}"), "page annotations must be scoped to the runtime flag token");
  assert.ok(!/class\^='clarifi-|class\*=' clarifi-|id\^='clarifi-|data-clarifi-ui|data-clarifi-extension/.test(uiFunction), "ClariFi ownership must not trust public classes, ids, or generic data markers");
  assert.ok(/if \(!isTrustedClariFiDemoOrigin\(\)\) return false;/.test(contentSource), "demo/example skip markers must be restricted to trusted ClariFi demo origins");
  assert.ok(!/node\.querySelector\?\.\("[^"]*class\^='clarifi-/.test(contentSource), "evidence collection must not remove page nodes with clarifi-* classes");
  assert.equal(contentSource.includes("cloneNode("), false, "content scanning should not clone website DOM");
  assert.ok(contentSource.includes("document.createTreeWalker"), "content scanning should use bounded TreeWalker text extraction");
  assert.ok(contentSource.includes("beforeinput"), "sensitive input warnings must block typed input before value insertion");
  assert.ok(contentSource.includes("pointerdown"), "sensitive input warnings should intercept pointer intent before focus settles");
  assert.ok(contentSource.includes("cancel.focus()"), "warning modal should focus the safe/default action");
  assert.ok(contentSource.includes("event.shiftKey"), "warning modal should trap reverse tab navigation");
  assert.ok(contentSource.includes("event.key === \"Escape\""), "warning modal should support Escape as safe cancel");
  assert.ok(contentSource.includes("restoreFocusOnProceed"), "focus should only restore after explicit proceed");
  assert.ok(contentSource.includes("let approvedInputs = new WeakMap()"), "input approvals must carry short-lived fingerprints");
  assert.ok(contentSource.includes("let approvedForms = new WeakMap()"), "form approvals must carry short-lived fingerprints");
  assert.ok(contentSource.includes("APPROVAL_TTL_MS"), "form/input approvals must expire");
  assert.equal(/consumeApproval\(approvedInputs/.test(contentSource), false, "input editing approval must not be consumed per character");
  assert.ok(contentSource.includes("document.addEventListener(\"blur\""), "input approval must end on blur");
  assert.ok(contentSource.includes("function invalidateApprovalsForNode"), "approval invalidation must be scoped to relevant nodes");
  assert.ok(contentSource.includes("isClariFiUiElement(target)) return"), "ClariFi-owned mutations must not invalidate approvals");
  assert.equal(contentSource.includes("approvalGeneration"), false, "unrelated mutations must not use a global approval generation");
  assert.ok(contentSource.includes("attributeFilter: [\"class\", \"style\", \"hidden\", \"aria-modal\", \"role\", \"href\", \"action\", \"type\", \"name\", \"id\"]"), "mutation observer must watch structural and navigation attributes");
  assert.ok(contentSource.includes("record.type === \"characterData\""), "mutation observer must rescan text changes");
  assert.ok(contentSource.includes("document.addEventListener(\"auxclick\""), "middle-click navigation must be inspected");
  assert.ok(contentSource.includes("function navigationIntent"), "blocked navigation must retain disposition metadata");
  assert.ok(contentSource.includes("MAX_VISUAL_DESCENDANTS"), "visual evidence collection must have a bounded descendant budget");
  assert.ok(contentSource.includes("shouldSkipFrameScan"), "empty noninteractive frames must skip expensive scanning");
  assert.equal(backgroundSource.includes("knownBadDomainsCache = {\n      ...data,"), false, "blocklist cache should not retain raw feed data");

  assert.equal(blocklist.normalizeHostname("bad_host.example"), "", "blocklist host normalization should reject underscores");
  assert.equal(blocklist.normalizeHostname("https://example.com/path)."), "example.com", "blocklist host normalization should trim trailing punctuation");
  assert.equal(blocklist.normalizeHostname("-bad.example"), "", "blocklist host normalization should reject malformed labels");
  assert.equal(blocklist.normalizeHostname("HTTPS://DANGER.EXAMPLE."), "danger.example", "blocklist normalization should lowercase and trim valid hosts");
  const compiledBlocklist = blocklist.compileBlocklist({
    exactHosts: ["bad_host.example", "danger.example."],
    apexDomains: ["safe.gov", "malware.example"],
    protectedRoots: [],
  });
  assert.equal(compiledBlocklist.exactHosts.has("bad_host.example"), false, "malformed exact hosts should be rejected");
  assert.equal(compiledBlocklist.exactHosts.has("danger.example"), true, "valid exact hosts should be normalized");
  assert.equal(compiledBlocklist.apexDomains.has("safe.gov"), false, "protected roots should not be promoted to broad apex blocks");
  assert.equal(compiledBlocklist.apexDomains.has("malware.example"), true, "valid apex blocks should compile");
  assert.equal(blocklist.findMatch("not-malware.example", compiledBlocklist), null, "blocklist matching must remain boundary-safe");

  const background = backgroundHarness({
    clarifiSafeBrowsingKey: "test-safe-key",
    clarifiAuditLog: [],
    clarifiFeedback: [],
  });
  const webSender = { url: "https://attacker.example/page", tab: { id: 1 }, frameId: 0 };
  const extensionSender = { url: "chrome-extension://clarifi-test/popup.html" };

  const deniedConfig = await sendMessage(background, { type: "GET_CONFIG" }, webSender);
  assert.equal(deniedConfig.ok, false, "sensitive config reads should reject non-extension senders");
  assert.equal(deniedConfig.error, "Unauthorized sender.", "sensitive config rejection should be explicit");
  const allowedConfig = await sendMessage(background, { type: "GET_CONFIG" }, extensionSender);
  assert.notEqual(allowedConfig.error, "Unauthorized sender.", "extension popup should still be able to read config");

  const deniedActivity = await sendMessage(background, { type: "GET_ACTIVITY" }, webSender);
  assert.equal(deniedActivity.ok, false, "local activity reads should reject webpage senders");

  await background.context.recordProtectionActivity(1, { score: 0, level: "Low" });
  await background.context.recordProtectionActivity(1, { score: 0, level: "Low" });
  await background.context.recordProtectionActivity(1, { score: 35, level: "Medium" });
  await background.context.recordProtectionActivity(1, { score: 78, level: "High" });
  const activity = await sendMessage(background, { type: "GET_ACTIVITY" }, extensionSender);
  assert.equal(activity.activity.pagesChecked, 1, "repeated scans in one navigation should count as one checked page");
  assert.equal(activity.activity.cautionResults, 1, "risk escalation should count one caution result");
  assert.equal(activity.activity.stopResults, 1, "risk escalation should count one stop result");
  await Promise.all([
    background.context.recordProtectionActivity(2, { score: 0, level: "Low" }),
    background.context.recordProtectionActivity(3, { score: 0, level: "Low" }),
  ]);
  const concurrentActivity = await sendMessage(background, { type: "GET_ACTIVITY" }, extensionSender);
  assert.equal(concurrentActivity.activity.pagesChecked, 3, "simultaneous tab scans should not lose local activity updates");

  await sendMessage(background, {
    type: "SAVE_CONFIG",
    config: {
      clarifiBackendUrl: "https://evil.example",
      clarifiAiEndpoint: "http://evil.example/api/analyze",
      clarifiAiEnabled: true,
    },
  }, extensionSender);
  assert.equal(background.savedStorage.clarifiBackendUrl, "", "arbitrary backend URLs should not be saved");
  assert.equal(background.savedStorage.clarifiAiEndpoint, "", "arbitrary AI endpoints should not be saved");

  await background.context.checkSafeBrowsing("https://example.com/login?token=abc&code=123&email=user@example.com&ok=1#secret");
  const safeBrowsingRequest = new URL(background.lastFetchUrl);
  const checkedUrl = decodeURIComponent(safeBrowsingRequest.searchParams.get("urls") || "");
  assert.equal(checkedUrl.includes("token=abc"), false, "Safe Browsing request should strip token params");
  assert.equal(checkedUrl.includes("code=123"), false, "Safe Browsing request should strip code params");
  assert.equal(checkedUrl.includes("email=user"), false, "Safe Browsing request should strip email params");
  assert.equal(checkedUrl.includes("#secret"), false, "Safe Browsing request should strip hash fragments");
  assert.ok(checkedUrl.includes("ok=1"), "Safe Browsing request should preserve nonsensitive query params");

  const feedbackHarness = backgroundHarness({ clarifiFeedback: [] });
  await sendMessage(feedbackHarness, {
    type: "SUBMIT_FEEDBACK",
    url: "https://example.com/reset?token=abc&verification=123&ok=1#secret",
    verdict: "false_positive",
  }, webSender);
  assert.equal(feedbackHarness.savedStorage.clarifiFeedback[0].url.includes("token=abc"), false, "feedback storage should strip token params");
  assert.equal(feedbackHarness.savedStorage.clarifiFeedback[0].url.includes("verification=123"), false, "feedback storage should strip verification params");

  const migrationHarness = backgroundHarness({
    clarifiWarningRecordSchema: 0,
    clarifiWarningHistory: [{ score: 35, level: "Medium", at: 1234 }],
  });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(migrationHarness.savedStorage.clarifiWarningRecordSchema, 1, "0.1.39 warning storage should migrate to schema v1");
  assert.equal(migrationHarness.savedStorage.clarifiWarningHistory[0].version, 1, "migrated warning records should be versioned");
  assert.equal(migrationHarness.savedStorage.clarifiWarningHistory[0].warning.state, "caution", "legacy Medium records should migrate to Caution");

  [
    ["Google login", "https://accounts.google.com/signin", "Google account login password"],
    ["Microsoft login", "https://login.microsoftonline.com/common/oauth2/v2.0/authorize", "Microsoft account sign in password"],
    ["Okta login", "https://example.okta.com/login", "Okta verify your account security code OTP"],
    ["Canvas LMS login", "https://canvas.instructure.com/login", "Canvas school LMS student login password"],
    ["Clever login", "https://clever.com/oauth/authorize", "Clever student login security code OTP"],
    ["ClassLink login", "https://launchpad.classlink.com/signin", "ClassLink school portal login password"],
    ["PowerSchool login", "https://powerschool.com/sign-in", "PowerSchool student and parent portal login password"],
    ["UMD login", "https://identity.umd.edu/login", "University of Maryland campus account login password"],
    ["UMBC login", "https://umbc.edu/login", "UMBC campus account login password"],
    ["Harvard login", "https://harvard.edu/login", "Harvard account login password"],
    ["Penn State login", "https://psu.edu/login", "Penn State account login password"],
    ["HCPSS dashboard", "https://hcpss.me/", "Canvas Clever Google Meet Office 365 student dashboard"],
    ["Stripe account", "https://stripe.com/login", "Stripe account dashboard billing security"],
    ["Visa account", "https://usa.visa.com/support.html", "Visa support account billing security"],
    ["McAfee account", "https://mcafee.com/my-account.html", "McAfee account dashboard security billing"],
  ].forEach(([name, url, text]) => {
    const result = scoring.scorePage({ url, title: name, pageText: text, dom: "<form><input type=\"password\"></form>" });
    assert.equal(result.level, "Low", `${name}: hardening must not raise trusted fixture above Low`);
    assert.equal(scoring.shouldShowUserWarning(result), false, `${name}: hardening must not show warning`);
  });

  console.log("Passed ClariFi security hardening assertions.");
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
