const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const extensionDir = path.join(__dirname, "..");
const background = fs.readFileSync(path.join(extensionDir, "background.js"), "utf8");
const scoring = fs.readFileSync(path.join(extensionDir, "scoring.js"), "utf8");
const warnings = fs.readFileSync(path.join(extensionDir, "warning-model.js"), "utf8");
const content = fs.readFileSync(path.join(extensionDir, "content.js"), "utf8");

assert.match(background, /sendPrivacySafeTelemetry\("protection_active"/);
assert.match(background, /consent_required/);
assert.match(background, /PRIVACY_SAFE_EVENT_TYPES/);
assert.match(background, /\.catch\(\(\) => \{\}\)/);
const analyticsImplementation = /sendPrivacySafeTelemetry|TRACK_TELEMETRY|google-analytics\.com|GA4_MEASUREMENT_ID/;
assert.doesNotMatch(scoring, analyticsImplementation);
assert.doesNotMatch(warnings, analyticsImplementation);
assert.doesNotMatch(content, analyticsImplementation);

console.log("Telemetry isolation tests passed.");
