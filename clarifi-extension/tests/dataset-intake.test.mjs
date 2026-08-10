import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { inspectSafety, validateRecord, duplicateReport } from "../scripts/dataset-intake.mjs";

function digest(value) { return crypto.createHash("sha256").update(value).digest("hex"); }
function record(fixture, overrides = {}) {
  const bytes = fs.readFileSync(fixture);
  return {
    id: "test-1", split: "unassigned", fixture, input: { type: "page_scan", url: "https://safe.example" },
    overallLabel: "legitimate", scamCategory: "none", legitimateCategory: "other", severity: "none",
    evidence: ["Captured page has no sensitive request."], sensitiveAction: "none", source: "test",
    collectionDate: "2026-08-03", domainFamily: "safe.example", campaignFamily: "test-campaign", templateFamily: "test-template",
    reviewerConfidence: .9, reviewerAgreement: "single_reviewer", representation: "synthetic", sourceProvenance: "synthetic_authored",
    captureSafety: { sanitizedBy: "tester", sanitizedAt: "2026-08-03", scriptsRemoved: true, networkResourcesRemoved: true, navigationNeutralized: true, sensitiveDataRemoved: true, sha256: digest(bytes) },
    ...overrides
  };
}

test("safe inert intake record passes", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarifi-intake-"));
  const fixture = path.join(dir, "safe.html");
  fs.writeFileSync(fixture, "<!doctype html><p>Offline fixture</p>");
  assert.deepEqual(validateRecord(record(fixture)), []);
});

test("active scripts and remote resources are rejected", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarifi-intake-"));
  const fixture = path.join(dir, "unsafe.html");
  fs.writeFileSync(fixture, '<script>alert(1)</script><img src="https://tracker.example/x">');
  const errors = inspectSafety(record(fixture));
  assert.ok(errors.includes("active script tag"));
  assert.ok(errors.includes("remote or navigable resource"));
});

test("near duplicates are flagged for human family review", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarifi-intake-"));
  const a = path.join(dir, "a.html"), b = path.join(dir, "b.html");
  fs.writeFileSync(a, "<p>verify your account now using this secure customer portal today</p>");
  fs.writeFileSync(b, "<p>verify your account now using this secure customer portal tomorrow</p>");
  const report = duplicateReport([record(a), record(b, { id: "test-2", fixture: b, captureSafety: { ...record(b).captureSafety } })]);
  assert.equal(report.probableNearDuplicates.length, 1);
});

