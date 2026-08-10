import { writeFileSync } from "node:fs";
import { gunzip } from "node:zlib";
import { promisify } from "node:util";

const gunzipAsync = promisify(gunzip);
const FEED_URL = "https://data.phishtank.com/data/online-valid.json.gz";

const PROTECTED_ROOTS = new Set([
  "1drv.ms", "about.me", "adalo.com", "adnxs.com", "adobe.com", "allmy.bio",
  "amazon.com", "apple.com", "app.link", "arcgis.com", "asana.com", "aweber.com",
  "baidu.com", "b-cdn.net", "bing.com", "bit.ly", "blinq.me", "box.com",
  "buff.ly", "chatgpt.com", "chase.com", "collegeboard.org", "commonapp.org",
  "coursera.com", "coursera.org", "coda.io", "criteo.com", "cutt.ly", "disq.us",
  "dnb.no", "dropbox.com", "espn.com", "facebook.com", "forms.gle", "goo.gl",
  "github.com", "gmail.com", "google.com", "icloud.com", "instagram.com",
  "instructure.com", "irs.gov", "linkedin.com", "lnkd.in", "live.com",
  "microsoft.com", "mlb.com", "mlb.tv", "netflix.com", "office.com",
  "openai.com", "outlook.com", "paypal.com", "reddit.com", "rebrand.ly",
  "rb.gy", "sharepoint.com", "slack.com", "spotify.com", "ssa.gov",
  "tinyurl.com", "tiny.cc", "t.co", "usps.com", "wellsfargo.com",
  "wikipedia.org", "x.com", "yahoo.com", "youtube.com", "zoom.us",
]);

const PROTECTED_APEX_HOSTS = new Set([
  "amazonaws.com", "appspot.com", "azurewebsites.net", "blogspot.com",
  "cloudfront.net", "firebaseapp.com", "framer.app", "github.io", "gitlab.io",
  "lovable.app", "netlify.app", "notion.site", "pages.dev", "repl.co",
  "replit.app", "squarespace.com", "vercel.app", "wasmer.app", "web.app",
  "webflow.io", "weebly.com", "wixsite.com", "wixstudio.com", "wordpress.com",
  "workers.dev",
]);

function normalizeHost(value) {
  try {
    const raw = String(value || "");
    const parsed = raw.includes("://") ? new URL(raw) : new URL(`https://${raw}`);
    return parsed.hostname.replace(/^www\./, "").toLowerCase();
  } catch (_) {
    return "";
  }
}

function isProtected(host) {
  if (!host) return true;
  if (/\.(edu|gov|mil)$/.test(host)) return true;
  if (PROTECTED_APEX_HOSTS.has(host)) return true;
  for (const root of PROTECTED_ROOTS) {
    if (host === root || host.endsWith(`.${root}`)) return true;
  }
  return false;
}

async function fetchFeed() {
  const response = await fetch(FEED_URL);
  if (!response.ok) throw new Error(`PhishTank feed returned HTTP ${response.status}`);
  const zipped = Buffer.from(await response.arrayBuffer());
  return JSON.parse((await gunzipAsync(zipped)).toString("utf8"));
}

async function main() {
  console.log("Fetching PhishTank verified online feed...");
  const entries = await fetchFeed();
  const seen = new Set();
  const exactHosts = [];

  for (const entry of entries) {
    if (entry?.verified !== "yes" || entry?.online !== "yes") continue;
    const host = normalizeHost(entry.url);
    if (!host || isProtected(host) || seen.has(host)) continue;
    seen.add(host);
    exactHosts.push({
      host,
      source: "phishtank",
      reason: entry.target ? `phishing:${String(entry.target).toLowerCase().replace(/\s+/g, "-")}` : "phishing",
      confidence: "verified",
      scope: "exact-host",
      falsePositiveRisk: "low",
    });
  }

  const output = {
    formatVersion: 3,
    generatedAt: new Date().toISOString(),
    policy: "conservative exact-host-first blocklist; protected apexes are excluded from broad production scoring",
    exactHosts,
    apexDomains: [],
  };

  writeFileSync("data/known_bad_domains.json", `${JSON.stringify(output, null, 2)}\n`);
  console.log(`Wrote ${exactHosts.length} exact hosts to data/known_bad_domains.json`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
