import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const manifestArg = process.argv[2];
const outputArg = process.argv[3];
if (!manifestArg) {
  throw new Error("Usage: node scripts/create-holdout-lock.mjs <frozen-holdout.jsonl> [holdout.lock.json]");
}

const manifestPath = path.resolve(manifestArg);
const outputPath = path.resolve(outputArg || path.join(process.cwd(), "dataset", "holdout.lock.json"));
const bytes = fs.readFileSync(manifestPath);
const lines = bytes.toString("utf8").split(/\r?\n/).filter((line) => line.trim());
const records = lines.map((line, index) => {
  try {
    return JSON.parse(line);
  } catch (error) {
    throw new Error(`Invalid JSON on holdout manifest line ${index + 1}: ${error.message}`);
  }
});
if (!records.length) throw new Error("The holdout manifest is empty.");
if (records.some((record) => record.split !== "holdout")) {
  throw new Error("Every record in the frozen manifest must have split=holdout.");
}

const lock = {
  schemaVersion: 1,
  split: "holdout",
  manifestSha256: crypto.createHash("sha256").update(bytes).digest("hex"),
  recordCount: records.length,
  frozenAt: new Date().toISOString(),
  notes: "Generated from the curator-owned frozen holdout manifest. The manifest itself must remain outside the development repository.",
};
fs.writeFileSync(outputPath, `${JSON.stringify(lock, null, 2)}\n`, { flag: "wx" });
console.log(`Created ${outputPath} for ${records.length} frozen holdout records.`);
