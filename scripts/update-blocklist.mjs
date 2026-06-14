import fs from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { getDomain } from "tldts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const blocklistPolicy = require("../clarifi-extension/blocklist-policy.js");
const outputPath = path.join(__dirname, "..", "clarifi-extension", "data", "known_bad_domains.json");
const appKey = String(process.env.PHISHTANK_APP_KEY || "").trim();
const feedUrl = appKey
  ? `https://data.phishtank.com/data/${encodeURIComponent(appKey)}/online-valid.json`
  : "https://data.phishtank.com/data/online-valid.json";
const MAX_ENTRIES = 50_000;
const migrateLegacy = process.argv.includes("--migrate-legacy");

function normalizeEntry(value) {
  return blocklistPolicy.classifyFeedUrl(
    value,
    (host) => getDomain(host, { allowPrivateDomains: true }) || host
  );
}

async function writeOutput(output) {
  await fs.writeFile(outputPath, `${JSON.stringify(output, null, 2)}\n`, "utf8");
}

if (migrateLegacy) {
  const existing = JSON.parse(await fs.readFile(outputPath, "utf8"));
  const legacyValues = Array.isArray(existing.domains)
    ? existing.domains
    : Array.isArray(existing.exactHosts) && /migrat/i.test(existing.source || "")
      ? existing.exactHosts
      : Array.isArray(existing.quarantinedLegacyHosts)
        ? existing.quarantinedLegacyHosts
      : [];
  if (!legacyValues.length) {
    throw new Error("Legacy migration requires lossy version 1 domain values.");
  }

  const quarantinedLegacyHosts = [...new Set(legacyValues
    .map((value) => blocklistPolicy.normalizeHostname(value))
    .filter((host) => host && !blocklistPolicy.isProtectedHost(host)))]
    .sort();
  const skippedProtectedCount = Number(existing.skippedProtectedCount || 0) +
    legacyValues.length - quarantinedLegacyHosts.length;
  await writeOutput({
    formatVersion: 2,
    source: `${String(existing.source || "Legacy local blocklist").replace(/; conservatively migrated.*$/i, "")}; lossy registrable-domain data quarantined`,
    sourceUrl: existing.sourceUrl || "",
    lastUpdated: existing.lastUpdated || "",
    migratedAt: new Date().toISOString(),
    matchPolicy: "only exactHosts and apexDomains can block; lossy legacy values are audit-only",
    protectedRoots: [...blocklistPolicy.PROTECTED_ROOTS].sort(),
    skippedProtectedCount,
    exactHosts: [],
    apexDomains: [],
    quarantinedLegacyHosts,
  });
  console.log(`Quarantined ${quarantinedLegacyHosts.length} lossy legacy entries.`);
  console.log(`Removed ${skippedProtectedCount} protected shared or trusted roots.`);
  process.exit(0);
}

const response = await fetch(feedUrl, {
  headers: {
    "User-Agent": "ClariFi blocklist updater/0.1 (+https://clarifihq.com)",
    Accept: "application/json",
  },
});

if (!response.ok) {
  throw new Error(
    `PhishTank download failed with HTTP ${response.status}. ` +
    "Set PHISHTANK_APP_KEY for reliable automated updates."
  );
}

const feed = await response.json();
if (!Array.isArray(feed)) throw new Error("PhishTank returned an unexpected JSON payload.");

const normalized = feed
  .filter((entry) => entry?.verified === "yes" && entry?.online === "yes")
  .map((entry) => normalizeEntry(entry.url))
  .filter((entry) => !entry.skipped);
const exactHosts = [...new Set(normalized
  .filter((entry) => entry.kind === "exact-host")
  .map((entry) => entry.value))]
  .sort()
  .slice(0, MAX_ENTRIES);
const apexDomains = [...new Set(normalized
  .filter((entry) => entry.kind === "apex-domain")
  .map((entry) => entry.value))]
  .sort()
  .slice(0, Math.max(0, MAX_ENTRIES - exactHosts.length));
const skippedProtectedCount = feed
  .filter((entry) => entry?.verified === "yes" && entry?.online === "yes")
  .map((entry) => normalizeEntry(entry.url))
  .filter((entry) => entry.reason === "protected-host")
  .length;

if (exactHosts.length + apexDomains.length < 100) {
  throw new Error(`Refusing to replace the blocklist with only ${exactHosts.length + apexDomains.length} entries.`);
}

const output = {
  formatVersion: 2,
  source: "PhishTank online-valid verified phishing feed",
  sourceUrl: "https://phishtank.org/developer_info.php",
  lastUpdated: new Date().toISOString(),
  matchPolicy: "exact hosts plus explicit apex domains; protected shared services excluded",
  protectedRoots: [...blocklistPolicy.PROTECTED_ROOTS].sort(),
  skippedProtectedCount,
  exactHosts,
  apexDomains,
};

await writeOutput(output);
console.log(`Wrote ${exactHosts.length} exact hosts and ${apexDomains.length} apex domains to ${outputPath}`);
console.log(`Skipped ${skippedProtectedCount} entries on protected shared or trusted services.`);
