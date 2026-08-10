const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const scoring = require("../scoring.js");

const fixtures = path.join(__dirname, "..", "fixtures");
const text = (name) => fs.readFileSync(path.join(fixtures, name), "utf8").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
const install = (options) => scoring.scoreInteractionRisk({
  type: "install_extension",
  url: options.sourceUrl,
  sourceUrl: options.sourceUrl,
  destinationUrl: options.destinationUrl || "",
  visibleText: options.visibleText,
  localText: options.localText,
  pageType: options.pageType || "unknown_sparse_page",
});

assert.equal(scoring.isOfficialExtensionMarketplaceUrl("https://chromewebstore.google.com/detail/name/id", { requireListing: true }), true);
assert.equal(scoring.isOfficialExtensionMarketplaceUrl("https://chromewebstore.google.com.evil.example/detail/name/id"), false);
assert.equal(scoring.isOfficialExtensionMarketplaceUrl("http://chromewebstore.google.com/detail/name/id"), false);

const opaque = install({ sourceUrl: "https://unrelated.example/offer", visibleText: "Add to Chrome", localText: text("extension-install-opaque-button.html") });
assert.equal(opaque.level, "Medium", `opaque install expected Medium, got ${opaque.level} (${opaque.score})`);
assert.ok(opaque.signals.some((signal) => signal.type === "unverified-extension-install"));

const intermediary = install({ sourceUrl: "https://product.example/addon", destinationUrl: "https://downloads.example/continue", visibleText: "Get extension", localText: text("extension-install-intermediary.html") });
assert.equal(intermediary.level, "High", `intermediary expected High, got ${intermediary.level} (${intermediary.score})`);

const mismatch = install({ sourceUrl: "https://product.example/addon", destinationUrl: "https://redirector.example/offer", visibleText: "Install extension", localText: text("extension-install-store-promise-mismatch.html") });
assert.equal(mismatch.level, "High");
assert.ok(mismatch.signals.some((signal) => signal.type === "link-mismatch"));

const coerced = install({ sourceUrl: "https://gate.example/watch", visibleText: "Add to Edge", localText: text("extension-install-coercive-gate.html") });
assert.equal(coerced.level, "High");

const official = install({ sourceUrl: "https://vendor.example/extension", destinationUrl: "https://chromewebstore.google.com/detail/clarifi/abcdefghijklmnop", visibleText: "Add to Chrome", localText: text("extension-install-official-product.html") });
assert.equal(official.level, "Low");

for (const passive of ["extension-install-article.html", "extension-install-passive-mention.html", "ordinary-software-privacy.html"]) {
  const result = install({ sourceUrl: "https://docs.example/page", visibleText: passive === "extension-install-article.html" ? "Read guide" : "Download", localText: text(passive), pageType: "news_article" });
  assert.equal(result.level, "Low", `${passive} should remain Low`);
}

const content = fs.readFileSync(path.join(__dirname, "..", "content.js"), "utf8");
assert.ok(content.includes("button,[role='button'],input[type='button'],input[type='submit'],a[href]"), "control discovery must cover buttons, roles, inputs, and anchors");
assert.ok(content.includes("destinationForActionableControl"), "controls must use bounded declarative destination extraction");
assert.ok(content.includes('"data-href", "data-url", "data-destination", "data-target-url", "formaction"'), "data/form destinations must be inspected");
assert.equal(content.includes("eval("), false, "destination discovery must never execute page script");

console.log("Passed unverified extension-install interaction and control-discovery regressions.");
