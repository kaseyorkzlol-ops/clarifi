const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const framework = require("./detection-eval-runner.js");

test("bootstrap labels validate and are development-only", () => {
  const records = framework.bootstrapRecords();
  assert.equal(records.length, 53);
  assert.doesNotThrow(() => framework.validate(records));
  assert.deepEqual(new Set(records.map((r) => r.split)), new Set(["development"]));
});

test("metrics include critical-surface false positives", () => {
  const rows = [
    { overallLabel: "scam", reviewerConfidence: 1, reviewerAgreement: "agreed", score: 70 },
    { overallLabel: "legitimate", legitimateCategory: "banking", reviewerConfidence: 1, reviewerAgreement: "agreed", score: 30 }
  ];
  const result = framework.metrics(rows, 25);
  assert.deepEqual(result.confusionMatrix, { TP: 1, FP: 1, TN: 0, FN: 0 });
  assert.equal(result.criticalSurfaceFalsePositives, 1);
});

test("leakage audit rejects a domain family crossing splits", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clarifi-data-"));
  const fixtureA = path.join(dir, "a.html");
  const fixtureB = path.join(dir, "b.html");
  fs.writeFileSync(fixtureA, "<p>one</p>");
  fs.writeFileSync(fixtureB, "<p>two</p>");
  const base = { campaignFamily: "c", templateFamily: "t" };
  const collisions = framework.leakageAudit([
    { ...base, id: "a", split: "development", fixture: fixtureA, domainFamily: "shared.example" },
    { ...base, id: "b", split: "validation", fixture: fixtureB, domainFamily: "shared.example", campaignFamily: "c2", templateFamily: "t2" }
  ]);
  assert.ok(collisions.some((x) => x.kind === "domainFamily"));
});

test("holdout cannot run without explicit final-evaluation approval", () => {
  const prior = process.env.CLARIFI_HOLDOUT_APPROVED;
  delete process.env.CLARIFI_HOLDOUT_APPROVED;
  assert.throws(() => framework.enforceHoldout("missing", [], "missing"), /sealed/);
  if (prior) process.env.CLARIFI_HOLDOUT_APPROVED = prior;
});
