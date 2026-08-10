import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const evalTools = require("../tests/detection-eval-runner.js");
const schema = JSON.parse(fs.readFileSync(new URL("../dataset/schema.json", import.meta.url), "utf8"));

function option(name) {
  const i = process.argv.indexOf(name);
  return i < 0 ? undefined : process.argv[i + 1];
}
function digest(value) { return crypto.createHash("sha256").update(value).digest("hex"); }
function readJsonl(file) {
  return fs.readFileSync(file, "utf8").split(/\r?\n/).filter(Boolean).map((line, i) => {
    try { return JSON.parse(line); } catch (e) { throw new Error(`${file}:${i + 1}: invalid JSON: ${e.message}`); }
  });
}
function enumValues(name) { return new Set(schema.properties[name].enum || []); }
function inspectSafety(record) {
  const errors = [];
  const fixture = path.resolve(record.fixture || "");
  const allowed = new Set([".html", ".htm", ".txt", ".json"]);
  if (!allowed.has(path.extname(fixture).toLowerCase())) errors.push("fixture type is not inert text/HTML/JSON");
  if (!fs.existsSync(fixture)) return [...errors, "fixture does not exist"];
  const stat = fs.statSync(fixture);
  if (!stat.isFile()) return [...errors, "fixture is not a regular file"];
  if (stat.size > 2_000_000) errors.push("fixture exceeds 2 MB intake limit");
  const bytes = fs.readFileSync(fixture);
  if (bytes.includes(0)) errors.push("fixture contains NUL/binary content");
  const text = bytes.toString("utf8");
  const checks = [
    [/<script\b/i, "active script tag"], [/\son[a-z]+\s*=/i, "inline event handler"], [/<(?:iframe|object|embed|applet)\b/i, "active embedded content"],
    [/(?:src|href|action)\s*=\s*["'](?:https?:)?\/\//i, "remote or navigable resource"], [/(?:src|href)\s*=\s*["']data:/i, "embedded data URL"],
    [/<form\b[^>]*action\s*=\s*["'](?!#|about:blank|javascript:void\(0\))/i, "non-neutral form action"], [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i, "private key material"],
    [/\b(?:\d[ -]*?){13,19}\b/, "possible payment-card number"], [/\b\d{3}-\d{2}-\d{4}\b/, "possible US SSN"]
  ];
  for (const [pattern, label] of checks) if (pattern.test(text)) errors.push(label);
  if (record.captureSafety?.sha256 !== digest(bytes)) errors.push("captureSafety.sha256 does not match fixture bytes");
  return errors;
}

function validateRecord(record) {
  const errors = [];
  for (const field of schema.required) if (record[field] === undefined || record[field] === null || record[field] === "") errors.push(`missing ${field}`);
  for (const field of ["split", "overallLabel", "scamCategory", "legitimateCategory", "severity", "sensitiveAction", "reviewerAgreement", "representation", "sourceProvenance"]) {
    if (!enumValues(field).has(record[field])) errors.push(`${field} has invalid value '${record[field]}'`);
  }
  if (!Array.isArray(record.evidence) || !record.evidence.length || record.evidence.some((x) => typeof x !== "string" || !x.trim())) errors.push("evidence must contain specific nonempty statements");
  if (!Number.isFinite(record.reviewerConfidence) || record.reviewerConfidence < 0 || record.reviewerConfidence > 1) errors.push("reviewerConfidence must be 0..1");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(record.collectionDate || "")) errors.push("collectionDate must be YYYY-MM-DD");
  if (record.overallLabel === "legitimate" && record.scamCategory !== "none") errors.push("legitimate record must have scamCategory=none");
  if (record.overallLabel === "scam" && record.legitimateCategory !== "none") errors.push("scam record must have legitimateCategory=none");
  if (record.overallLabel === "legitimate" && record.severity !== "none") errors.push("legitimate record must have severity=none");
  if (record.sourceProvenance === "synthetic_authored" && record.representation !== "synthetic") errors.push("synthetic provenance requires synthetic representation");
  if (record.sourceProvenance === "real_world_observed" && record.representation !== "sanitized_snapshot") errors.push("real-world provenance requires sanitized_snapshot representation");
  const safety = record.captureSafety || {};
  for (const flag of ["scriptsRemoved", "networkResourcesRemoved", "navigationNeutralized", "sensitiveDataRemoved"]) if (safety[flag] !== true) errors.push(`captureSafety.${flag} must be true`);
  if (!/^[a-f0-9]{64}$/.test(safety.sha256 || "")) errors.push("captureSafety.sha256 must be lowercase SHA-256");
  return [...errors, ...inspectSafety(record)];
}

function tokenize(text) { return new Set(evalTools.normalizedContent(text).split(/\W+/).filter((x) => x.length > 2)); }
function jaccard(a, b) {
  let intersection = 0;
  for (const x of a) if (b.has(x)) intersection++;
  return intersection / Math.max(1, a.size + b.size - intersection);
}
function duplicateReport(records) {
  const report = { exact: [], normalized: [], probableNearDuplicates: [], familyConflicts: [] };
  const prepared = records.map((r) => {
    const text = fs.readFileSync(path.resolve(r.fixture), "utf8");
    return { r, exact: digest(text), normalized: digest(evalTools.normalizedContent(text)), tokens: tokenize(text) };
  });
  for (let i = 0; i < prepared.length; i++) for (let j = i + 1; j < prepared.length; j++) {
    const a = prepared[i], b = prepared[j];
    if (a.exact === b.exact) report.exact.push([a.r.id, b.r.id]);
    else if (a.normalized === b.normalized) report.normalized.push([a.r.id, b.r.id]);
    else {
      const similarity = jaccard(a.tokens, b.tokens);
      if (similarity >= 0.80) report.probableNearDuplicates.push({ a: a.r.id, b: b.r.id, similarity: Number(similarity.toFixed(3)) });
    }
    if (a.r.split !== b.r.split && ["domainFamily", "campaignFamily", "templateFamily"].some((k) => a.r[k] === b.r[k])) report.familyConflicts.push({ a: a.r.id, b: b.r.id });
  }
  return report;
}

function encrypt(records, passphrase, output) {
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(passphrase, salt, 32);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(records.map((r) => JSON.stringify(r)).join("\n") + "\n");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  fs.writeFileSync(output, JSON.stringify({ version: 1, algorithm: "aes-256-gcm+scrypt", salt: salt.toString("base64"), iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), ciphertext: ciphertext.toString("base64"), plaintextSha256: digest(plaintext), recordCount: records.length }, null, 2));
}

function assign(records, outputDir) {
  if (option("--role") !== "curator") throw new Error("Assignment requires --role curator and must run outside the development workspace.");
  const valKey = process.env.CLARIFI_VALIDATION_KEY, holdoutKey = process.env.CLARIFI_HOLDOUT_KEY;
  if (!valKey || valKey.length < 16 || !holdoutKey || holdoutKey.length < 16) throw new Error("Set distinct CLARIFI_VALIDATION_KEY and CLARIFI_HOLDOUT_KEY values of at least 16 characters.");
  if (valKey === holdoutKey) throw new Error("Validation and holdout keys must differ.");
  fs.mkdirSync(outputDir, { recursive: true });
  const parent = records.map((_, i) => i);
  const find = (i) => parent[i] === i ? i : (parent[i] = find(parent[i]));
  const union = (a, b) => { a = find(a); b = find(b); if (a !== b) parent[b] = a; };
  for (const field of ["domainFamily", "campaignFamily", "templateFamily"]) {
    const first = new Map();
    records.forEach((r, i) => first.has(r[field]) ? union(i, first.get(r[field])) : first.set(r[field], i));
  }
  const groups = new Map();
  records.forEach((r, i) => {
    const root = find(i);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(r);
  });
  const seed = option("--seed") || crypto.randomBytes(16).toString("hex");
  const ordered = [...groups.values()].sort((a, b) => digest(`${seed}:${a.map((r) => r.id).sort().join("|")}`).localeCompare(digest(`${seed}:${b.map((r) => r.id).sort().join("|")}`)));
  const buckets = { development: [], validation: [], holdout: [] }, targets = { development: .6, validation: .2, holdout: .2 };
  for (const group of ordered) {
    const choice = Object.keys(buckets).sort((a, b) => (buckets[a].length / targets[a]) - (buckets[b].length / targets[b]))[0];
    buckets[choice].push(...group.map((r) => ({ ...r, split: choice })));
  }
  fs.writeFileSync(path.join(outputDir, "development.jsonl"), buckets.development.map((r) => JSON.stringify(r)).join("\n") + "\n");
  encrypt(buckets.validation, valKey, path.join(outputDir, "validation.sealed.json"));
  encrypt(buckets.holdout, holdoutKey, path.join(outputDir, "holdout.sealed.json"));
  const assignment = { generatedAt: new Date().toISOString(), seedSha256: digest(seed), familyGroups: groups.size, counts: Object.fromEntries(Object.entries(buckets).map(([k, v]) => [k, v.length])), note: "Seed plaintext and sealed-set keys remain curator-controlled." };
  fs.writeFileSync(path.join(outputDir, "assignment-summary.json"), JSON.stringify(assignment, null, 2));
  console.log(JSON.stringify(assignment, null, 2));
}

function main() {
  const manifest = option("--manifest");
  if (!manifest) throw new Error("Usage: node dataset-intake.mjs --manifest intake.jsonl [--report report.json] [--assign out --role curator]");
  const records = readJsonl(path.resolve(manifest));
  const ids = new Set(), errors = [];
  for (const r of records) {
    if (ids.has(r.id)) errors.push(`${r.id}: duplicate id`);
    ids.add(r.id);
    for (const e of validateRecord(r)) errors.push(`${r.id || "<unknown>"}: ${e}`);
  }
  const duplicates = errors.some((e) => e.includes("fixture does not exist")) ? {} : duplicateReport(records);
  const report = { generatedAt: new Date().toISOString(), recordCount: records.length, valid: errors.length === 0, errors, duplicates };
  if (option("--report")) fs.writeFileSync(path.resolve(option("--report")), JSON.stringify(report, null, 2));
  if (errors.length) throw new Error(`Intake rejected with ${errors.length} error(s). See --report output.\n${errors.slice(0, 20).join("\n")}`);
  if (duplicates.exact.length || duplicates.normalized.length || duplicates.familyConflicts.length) throw new Error("Intake rejected due to exact/normalized duplicates or cross-split family conflicts. Review the duplicate report.");
  console.log(`Accepted ${records.length} records; ${duplicates.probableNearDuplicates.length} probable near-duplicate pair(s) require human family review.`);
  if (option("--assign")) assign(records, path.resolve(option("--assign")));
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) main();

export { validateRecord, inspectSafety, duplicateReport, assign };
