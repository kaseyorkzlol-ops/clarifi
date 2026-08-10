const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const warnings = require("../warning-model.js");
const features = require("../feature-flags.js");

assert.equal(features.isEnabled("calmIntervention"), true, "calm intervention must ship enabled");
assert.equal(features.isEnabled("connectedAi"), false, "connected AI must remain disabled");

assert.equal(warnings.stateFor({ score: 0, level: "Low" }), "quiet");
assert.equal(warnings.stateFor({ score: 24, level: "Low" }), "quiet");
assert.equal(warnings.stateFor({ score: 25, level: "Low" }), "caution");
assert.equal(warnings.stateFor({ score: 59, level: "Medium" }), "caution");
assert.equal(warnings.stateFor({ score: 60, level: "Medium" }), "stop");
assert.equal(warnings.stateFor({ score: 0, level: "High" }), "stop");
assert.equal(warnings.stateFor({ score: "bad", level: "" }), "quiet");

const caution = warnings.normalize({
  score: 35,
  level: "Medium",
  primaryRisk: { what: "The destination does not match the visible link.", action: "Verify the official site." },
  signals: [{ type: "link-mismatch", level: "Medium" }],
});
assert.equal(caution.version, 1);
assert.equal(caution.state, "caution");
assert.match(caution.headline, /Take a moment/i);
assert.ok(caution.trigger);
assert.ok(caution.consequence);
assert.ok(caution.recommendedAction.label);
assert.equal(caution.details.score, 35);

const stop = warnings.normalize({ score: 80, level: "High", primaryRisk: { what: "Urgent payment request." } });
assert.equal(stop.state, "stop");
assert.match(stop.consequence, /information or money/i);

const extensionDir = path.join(__dirname, "..");
const manifest = JSON.parse(fs.readFileSync(path.join(extensionDir, "manifest.json"), "utf8"));
assert.equal(manifest.version, "0.1.44");
assert.ok(manifest.content_scripts[0].js.indexOf("warning-model.js") < manifest.content_scripts[0].js.indexOf("content.js"));

const content = fs.readFileSync(path.join(extensionDir, "content.js"), "utf8");
assert.match(content, /What ClariFi noticed/);
assert.match(content, /What could happen/);
assert.match(content, /Safest next step/);
assert.match(content, /Show diagnostic details/);
assert.match(content, /prefers-reduced-motion/);
assert.match(content, /event\.key === "Escape"/);
assert.match(content, /cancel\.focus\(\)/);

const onboarding = fs.readFileSync(path.join(extensionDir, "onboarding.html"), "utf8");
assert.match(onboarding, /Safe demonstration/);
assert.match(onboarding, /data-demo-state="quiet"/);
assert.match(onboarding, /data-demo-state="caution"/);
assert.match(onboarding, /data-demo-state="stop"/);

const background = fs.readFileSync(path.join(extensionDir, "background.js"), "utf8");
assert.match(background, /WARNING_RECORD_SCHEMA_VERSION = 1/);
assert.match(background, /migrateWarningStorage/);

console.log("Passed ClariFi normalized warning model assertions.");
