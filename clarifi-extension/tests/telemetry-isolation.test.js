const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const extensionDir = path.join(__dirname, "..");
const background = fs.readFileSync(path.join(extensionDir, "background.js"), "utf8");
const scoring = fs.readFileSync(path.join(extensionDir, "scoring.js"), "utf8");
const warnings = fs.readFileSync(path.join(extensionDir, "warning-model.js"), "utf8");
const content = fs.readFileSync(path.join(extensionDir, "content.js"), "utf8");

assert.match(background, /sendPrivacySafeTelemetry\("protection_active"/);
assert.match(background, /PRIVACY_SAFE_EVENT_TYPES/);
assert.match(background, /\.catch\(\(\) => \{\}\)/);

// Analytics is opt-out by default: only an explicit `false` (the user turning it
// off in Settings) may skip a report - an unset/never-touched value must NOT skip.
assert.match(background, /user_opted_out/);
assert.match(background, /ANALYTICS_ENABLED_KEY\]\s*===\s*false/, "the consent gate must check for explicit opt-out, not require explicit opt-in");
assert.doesNotMatch(background, /ANALYTICS_ENABLED_KEY\]\s*!==\s*true\)\s*return/, "must not silently regress to opt-in-only gating");

// All-time "pages analyzed" reporting: must only report CLOSED days (never the
// still-accumulating current day, which would undercount every day down to the
// number of pings rather than the number of pages actually checked), must be
// wired into the same startup points as install reporting, and must stay behind
// the same consent gate as every other privacy-safe event.
assert.match(background, /function reportClosedDayPageCounts/);
assert.match(background, /entry\.day !== today/, "closed-day reporting must exclude the in-progress current day");
assert.match(background, /"pages_checked"/);
assert.match(background, /"day"\]/, "day must be in the allowed telemetry param list");
assert.match(background, /reportClosedDayPageCounts\(\)\.catch\(\(\) => \{\}\)/g);
// The idempotency key and write path belong on the server (route.ts), not in the
// extension - the client should only ever send raw counts, never know the RPC name.
assert.doesNotMatch(background, /record_daily_pages_checked/);
const analyticsImplementation = /sendPrivacySafeTelemetry|TRACK_TELEMETRY|google-analytics\.com|GA4_MEASUREMENT_ID/;
assert.doesNotMatch(scoring, analyticsImplementation);
assert.doesNotMatch(warnings, analyticsImplementation);
assert.doesNotMatch(content, analyticsImplementation);

console.log("Telemetry isolation tests passed.");
