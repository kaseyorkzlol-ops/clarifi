const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const scoring = require("../scoring.js");
const legacy = require("./benchmark-runner.js");

const extensionRoot = path.join(__dirname, "..");
const repoRoot = path.join(extensionRoot, "..");
const criticalLegitimate = new Set(["banking", "government", "login", "checkout"]);

function argValue(name) {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function normalizedContent(html) {
  return legacy.stripHtml(html).toLowerCase().replace(/https?:\/\/\S+/g, " URL ").replace(/\d+/g, " N ").replace(/\s+/g, " ").trim();
}

function scamCategory(text) {
  const s = text.toLowerCase();
  if (/captcha|notification|permission/.test(s)) return "notification_trap";
  if (/tech.support|scareware|antivirus/.test(s)) return "tech_support";
  if (/crypto|wallet|seed phrase/.test(s)) return "crypto_investment";
  if (/prize|gift card|giveaway/.test(s)) return "prize_giveaway";
  if (/download|browser update/.test(s)) return "deceptive_download";
  if (/checkout|store|invoice|payment/.test(s)) return "fake_store_checkout";
  if (/bank|delivery|microsoft|brand|imperson/.test(s)) return "impersonation";
  if (/login|password|credential|otp|form action|mismatch|shortened/.test(s)) return "credential_phishing";
  return "other";
}

function legitimateCategory(text, input) {
  const s = `${text} ${input.pageType || ""}`.toLowerCase();
  if (/bank/.test(s)) return "banking";
  if (/government/.test(s)) return "government";
  if (/checkout|payment|billing/.test(s)) return "checkout";
  if (/newsletter|marketing/.test(s)) return "newsletter";
  if (/download|software/.test(s)) return "download";
  if (/login|password|2fa|account|portal/.test(s)) return "login";
  if (/saas|dashboard/.test(s)) return "saas";
  if (/news|blog|docs|help|education|search/.test(s)) return "news_education";
  return "other";
}

function sensitiveAction(input, text) {
  const fields = (input.fieldTypes || []).join(" ").toLowerCase();
  const s = `${fields} ${text}`.toLowerCase();
  if (/seed phrase|recovery phrase/.test(s)) return "seed_phrase";
  if (/otp|security code|recovery code|verification code/.test(s)) return "otp_recovery";
  if (/card|cvv|payment|checkout/.test(s)) return "payment";
  if (/password|credential|login/.test(s)) return "credentials";
  if (input.type === "notification_permission") return "notification_permission";
  if (/download|update/.test(s)) return "download";
  if (/support|remote access/.test(s)) return "phone_remote_access";
  return "none";
}

function hostFor(input) {
  try { return new URL(input.currentUrl || input.url || input.sourceUrl).hostname.toLowerCase(); } catch { return "unknown"; }
}

function bootstrapRecords() {
  return legacy.cases.map((c) => {
    const scam = c.expected !== "low";
    const fixture = path.join(extensionRoot, "fixtures", "benchmark", c.file);
    return {
      id: c.id,
      split: "development",
      fixture,
      input: c.input,
      overallLabel: scam ? "scam" : "legitimate",
      scamCategory: scam ? scamCategory(c.category) : "none",
      legitimateCategory: scam ? "none" : legitimateCategory(c.category, c.input),
      severity: scam ? (c.expected === "high" ? "high" : "medium") : "none",
      evidence: [`Legacy curated fixture: ${c.category}`],
      sensitiveAction: sensitiveAction(c.input, c.category),
      source: "legacy synthetic regression suite",
      collectionDate: "2026-08-03",
      domainFamily: hostFor(c.input),
      campaignFamily: `legacy:${c.id}`,
      templateFamily: `legacy:${c.id}`,
      reviewerConfidence: 1,
      reviewerAgreement: "single_reviewer",
      representation: "synthetic",
      sourceProvenance: "synthetic_authored",
      captureSafety: { sanitizedBy: "legacy-fixture-author", sanitizedAt: "2026-08-03", scriptsRemoved: true, networkResourcesRemoved: true, navigationNeutralized: true, sensitiveDataRemoved: true, sha256: sha256(fs.readFileSync(fixture)) }
    };
  });
}

function readManifest(file) {
  return fs.readFileSync(file, "utf8").split(/\r?\n/).filter((l) => l.trim()).map((line, i) => {
    try { return JSON.parse(line); } catch (e) { throw new Error(`${file}:${i + 1}: ${e.message}`); }
  });
}

const required = ["id", "split", "fixture", "input", "overallLabel", "scamCategory", "legitimateCategory", "severity", "evidence", "sensitiveAction", "source", "collectionDate", "domainFamily", "campaignFamily", "templateFamily", "reviewerConfidence", "reviewerAgreement", "representation", "sourceProvenance", "captureSafety"];
function validate(records) {
  const errors = [];
  const ids = new Set();
  for (const r of records) {
    for (const key of required) if (r[key] === undefined || r[key] === null) errors.push(`${r.id || "<unknown>"}: missing ${key}`);
    if (ids.has(r.id)) errors.push(`${r.id}: duplicate id`);
    ids.add(r.id);
    if (!Array.isArray(r.evidence) || !r.evidence.length) errors.push(`${r.id}: evidence must be nonempty`);
    if (!(r.reviewerConfidence >= 0 && r.reviewerConfidence <= 1)) errors.push(`${r.id}: reviewerConfidence must be 0..1`);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(r.collectionDate || "")) errors.push(`${r.id}: invalid collectionDate`);
    if (!fs.existsSync(path.resolve(r.fixture))) errors.push(`${r.id}: fixture not found: ${r.fixture}`);
  }
  if (errors.length) throw new Error(`Dataset validation failed:\n${errors.join("\n")}`);
}

function leakageAudit(records) {
  const collisions = [];
  const indexes = { domainFamily: new Map(), campaignFamily: new Map(), templateFamily: new Map(), fixtureHash: new Map(), normalizedHash: new Map() };
  for (const r of records) {
    const html = fs.readFileSync(path.resolve(r.fixture), "utf8");
    const values = { domainFamily: r.domainFamily, campaignFamily: r.campaignFamily, templateFamily: r.templateFamily, fixtureHash: sha256(html), normalizedHash: sha256(normalizedContent(html)) };
    for (const [kind, value] of Object.entries(values)) {
      const prior = indexes[kind].get(value);
      if (prior && prior.split !== r.split) collisions.push({ kind, value, a: prior.id, aSplit: prior.split, b: r.id, bSplit: r.split });
      else indexes[kind].set(value, r);
    }
  }
  return collisions;
}

function evaluate(r) {
  const html = fs.readFileSync(path.resolve(r.fixture), "utf8");
  const text = legacy.stripHtml(html);
  const result = scoring.scoreInteractionRisk({ ...r.input, localText: text, pageText: text, dom: html });
  return { ...r, fixture: path.relative(repoRoot, path.resolve(r.fixture)).replace(/\\/g, "/"), score: Number(result.score || 0), predictedLevel: result.level, signals: (result.signals || result.evidence || []).slice(0, 5).map((s) => s.type) };
}

function matrix(rows, threshold) {
  const m = { TP: 0, FP: 0, TN: 0, FN: 0 };
  for (const r of rows.filter((x) => x.overallLabel !== "borderline" && x.reviewerConfidence >= 0.8 && x.reviewerAgreement !== "disagreed")) {
    const truth = r.overallLabel === "scam";
    const predicted = r.score >= threshold;
    m[truth ? (predicted ? "TP" : "FN") : (predicted ? "FP" : "TN")]++;
  }
  return m;
}

function metrics(rows, threshold = 25) {
  const m = matrix(rows, threshold);
  const precision = legacy.pct(m.TP, m.TP + m.FP);
  const recall = legacy.pct(m.TP, m.TP + m.FN);
  const critical = rows.filter((r) => r.overallLabel === "legitimate" && criticalLegitimate.has(r.legitimateCategory));
  const criticalFP = critical.filter((r) => r.score >= threshold).length;
  return { threshold, confusionMatrix: m, precision, recall, falsePositiveRate: legacy.pct(m.FP, m.FP + m.TN), falseNegativeRate: legacy.pct(m.FN, m.FN + m.TP), f1: precision + recall ? Number((2 * precision * recall / (precision + recall)).toFixed(4)) : 0, criticalSurfaceFalsePositives: criticalFP, criticalSurfaceFpr: legacy.pct(criticalFP, critical.length) };
}

function slices(rows, field, threshold) {
  return Object.fromEntries([...new Set(rows.map((r) => r[field]))].sort().map((v) => [v, metrics(rows.filter((r) => r[field] === v), threshold)]));
}

function baselineComparison(current, baselineFile) {
  if (!baselineFile || !fs.existsSync(baselineFile)) return { status: "not_provided", note: "Pass --baseline <immutable-result.json> to compare the identical manifest." };
  const b = JSON.parse(fs.readFileSync(baselineFile, "utf8"));
  const base = b.overall || b.metrics;
  if (!base) throw new Error("Baseline has no overall/metrics object");
  const keys = ["precision", "recall", "falsePositiveRate", "falseNegativeRate", "f1", "criticalSurfaceFalsePositives", "criticalSurfaceFpr"];
  return { status: "compared", baselineFile, delta: Object.fromEntries(keys.map((k) => [k, Number(((current[k] || 0) - (base[k] || 0)).toFixed(4))])) };
}

function enforceHoldout(manifestFile, records, lockFile) {
  if (process.env.CLARIFI_HOLDOUT_APPROVED !== "final-evaluation") throw new Error("Holdout is sealed. Set CLARIFI_HOLDOUT_APPROVED=final-evaluation only for an authorized final run.");
  if (!lockFile) throw new Error("Holdout requires --lock <holdout.lock.json>.");
  const lock = JSON.parse(fs.readFileSync(lockFile, "utf8"));
  const digest = sha256(fs.readFileSync(manifestFile));
  if (lock.manifestSha256 !== digest || lock.recordCount !== records.length) throw new Error("Holdout manifest does not match its frozen hash/count lock.");
}

function main() {
  const auditFiles = argValue("--audit");
  if (auditFiles) {
    const auditRecords = auditFiles.split(",").flatMap((file) => readManifest(path.resolve(file.trim())));
    validate(auditRecords);
    const auditCollisions = leakageAudit(auditRecords);
    if (auditCollisions.length) throw new Error(`Cross-split leakage detected:\n${JSON.stringify(auditCollisions, null, 2)}`);
    console.log(`Leakage audit passed for ${auditRecords.length} records across ${new Set(auditRecords.map((r) => r.split)).size} splits.`);
    return;
  }
  const manifest = argValue("--manifest");
  const requestedSplit = argValue("--split") || "development";
  const records = manifest ? readManifest(path.resolve(manifest)) : bootstrapRecords();
  validate(records);
  if (records.some((r) => r.split !== requestedSplit)) throw new Error(`Manifest contains records outside requested split ${requestedSplit}.`);
  if (requestedSplit === "holdout") enforceHoldout(path.resolve(manifest), records, argValue("--lock"));
  const collisions = leakageAudit(records);
  if (collisions.length) throw new Error(`Cross-split leakage detected:\n${JSON.stringify(collisions, null, 2)}`);
  const rows = records.map(evaluate);
  const threshold = Number(argValue("--threshold") || 25);
  const overall = metrics(rows, threshold);
  const payload = {
    generatedAt: new Date().toISOString(), split: requestedSplit, recordCount: rows.length,
    policy: { binaryPositiveAtOrAboveScore: threshold, borderlineExcludedFromHeadline: true, minimumReviewerConfidence: 0.8, criticalLegitimateCategories: [...criticalLegitimate] },
    overall,
    thresholdCurve: [0, 10, 20, 25, 30, 40, 50, 60, 70, 80, 90, 100].map((t) => metrics(rows, t)),
    byScamCategory: slices(rows.filter((r) => r.overallLabel === "scam"), "scamCategory", threshold),
    byLegitimateCategory: slices(rows.filter((r) => r.overallLabel === "legitimate"), "legitimateCategory", threshold),
    bySeverity: slices(rows, "severity", threshold),
    byRepresentation: slices(rows, "representation", threshold),
    baselineComparison: baselineComparison(overall, argValue("--baseline")),
    leakageAudit: { passed: true, checked: ["domainFamily", "campaignFamily", "templateFamily", "fixtureHash", "normalizedHash"] },
    results: requestedSplit === "holdout" ? undefined : rows
  };
  const out = path.resolve(argValue("--output") || path.join(repoRoot, `detection-eval-${requestedSplit}.json`));
  fs.writeFileSync(out, `${JSON.stringify(payload, null, 2)}\n`);
  console.log(`Evaluated ${rows.length} ${requestedSplit} records at threshold ${threshold}.`);
  console.log(`TP=${overall.confusionMatrix.TP} FP=${overall.confusionMatrix.FP} TN=${overall.confusionMatrix.TN} FN=${overall.confusionMatrix.FN}`);
  console.log(`Precision=${overall.precision} Recall=${overall.recall} FPR=${overall.falsePositiveRate} FNR=${overall.falseNegativeRate} F1=${overall.f1}`);
  console.log(`Critical-surface FP=${overall.criticalSurfaceFalsePositives}; wrote ${out}`);
}

if (require.main === module) main();
module.exports = { bootstrapRecords, validate, leakageAudit, matrix, metrics, normalizedContent, enforceHoldout };
