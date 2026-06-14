import fs from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { getDomain } from "tldts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outputPath = path.join(__dirname, "..", "clarifi-extension", "data", "known_bad_domains.json");
const appKey = String(process.env.PHISHTANK_APP_KEY || "").trim();
const feedUrl = appKey
  ? `https://data.phishtank.com/data/${encodeURIComponent(appKey)}/online-valid.json`
  : "https://data.phishtank.com/data/online-valid.json";
const MAX_DOMAINS = 50_000;
const TRUSTED_ROOTS = new Set([
  "amazon.com", "apple.com", "chatgpt.com", "collegeboard.org", "commonapp.org",
  "coursera.org", "github.com", "google.com", "irs.gov", "linkedin.com",
  "microsoft.com", "openai.com", "paypal.com", "reddit.com", "slack.com",
  "usps.com", "wikipedia.org", "youtube.com",
]);

function normalizeEntry(value) {
  try {
    const parsed = new URL(String(value || ""));
    if (!["http:", "https:"].includes(parsed.protocol)) return "";
    const host = parsed.hostname.replace(/^www\./, "").toLowerCase();
    const registrable = getDomain(host, { allowPrivateDomains: true }) || host;
    if (TRUSTED_ROOTS.has(registrable)) return "";
    return registrable;
  } catch {
    return "";
  }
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

const domains = [...new Set(feed
  .filter((entry) => entry?.verified === "yes" && entry?.online === "yes")
  .map((entry) => normalizeEntry(entry.url))
  .filter(Boolean))]
  .sort()
  .slice(0, MAX_DOMAINS);

if (domains.length < 100) {
  throw new Error(`Refusing to replace the blocklist with only ${domains.length} domains.`);
}

const output = {
  source: "PhishTank online-valid verified phishing feed",
  sourceUrl: "https://phishtank.org/developer_info.php",
  lastUpdated: new Date().toISOString(),
  domains,
};

await fs.writeFile(outputPath, `${JSON.stringify(output, null, 2)}\n`, "utf8");
console.log(`Wrote ${domains.length} domains to ${outputPath}`);
