// ClariFi local blocklist matching policy.

(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ClariFiBlocklist = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  const PROTECTED_ROOTS = new Set([
    "1drv.ms",
    "about.me",
    "adalo.com",
    "adnxs.com",
    "adobe.com",
    "allmy.bio",
    "amazon.com",
    "apple.com",
    "app.link",
    "arcgis.com",
    "asana.com",
    "aweber.com",
    "baidu.com",
    "b-cdn.net",
    "bing.com",
    "bit.ly",
    "blinq.me",
    "box.com",
    "buff.ly",
    "chatgpt.com",
    "chase.com",
    "collegeboard.org",
    "commonapp.org",
    "coursera.com",
    "coursera.org",
    "coda.io",
    "criteo.com",
    "cutt.ly",
    "disq.us",
    "dnb.no",
    "dropbox.com",
    "espn.com",
    "facebook.com",
    "forms.gle",
    "goo.gl",
    "github.com",
    "gmail.com",
    "google.com",
    "icloud.com",
    "instagram.com",
    "instructure.com",
    "irs.gov",
    "linkedin.com",
    "lnkd.in",
    "live.com",
    "microsoft.com",
    "mlb.com",
    "mlb.tv",
    "netflix.com",
    "office.com",
    "openai.com",
    "outlook.com",
    "paypal.com",
    "reddit.com",
    "rebrand.ly",
    "rb.gy",
    "sharepoint.com",
    "slack.com",
    "spotify.com",
    "ssa.gov",
    "tinyurl.com",
    "tiny.cc",
    "t.co",
    "usps.com",
    "wellsfargo.com",
    "wikipedia.org",
    "x.com",
    "yahoo.com",
    "youtube.com",
    "zoom.us",
  ]);

  const PROTECTED_APEX_HOSTS = new Set([
    "amazonaws.com",
    "appspot.com",
    "azurewebsites.net",
    "blogspot.com",
    "cloudfront.net",
    "firebaseapp.com",
    "framer.app",
    "github.io",
    "gitlab.io",
    "lovable.app",
    "netlify.app",
    "notion.site",
    "pages.dev",
    "repl.co",
    "replit.app",
    "squarespace.com",
    "vercel.app",
    "wasmer.app",
    "web.app",
    "webflow.io",
    "weebly.com",
    "wixsite.com",
    "wixstudio.com",
    "wordpress.com",
    "workers.dev",
  ]);

  function normalizeHostname(value) {
    try {
      const raw = String(value || "").trim().replace(/[)\].,;:'"\s]+$/g, "");
      if (!raw || raw.includes("_")) return "";
      const parsed = raw.includes("://")
        ? new URL(raw)
        : new URL(`https://${raw}`);
      if (!["http:", "https:"].includes(parsed.protocol)) return "";
      const host = parsed.hostname.replace(/^www\./, "").toLowerCase().replace(/\.+$/g, "");
      if (!host || host.length > 253 || host.includes("_") || host.includes("..")) return "";
      if (!/^[a-z0-9.-]+$/.test(host)) return "";
      if (host.split(".").some((label) => !label || label.length > 63 || label.startsWith("-") || label.endsWith("-"))) return "";
      return host;
    } catch (_) {
      return "";
    }
  }

  function hostMatchesRoot(host, root) {
    return host === root || host.endsWith(`.${root}`);
  }

  function isProtectedHost(value, extraProtectedRoots = []) {
    const host = normalizeHostname(value);
    if (!host) return false;
    if (/\.(?:edu|gov|mil)$/.test(host)) return true;
    const roots = [...PROTECTED_ROOTS, ...(extraProtectedRoots || [])];
    if (roots.some((root) => hostMatchesRoot(host, normalizeHostname(root)))) return true;
    return PROTECTED_APEX_HOSTS.has(host);
  }

  function entryHostname(entry, propertyName) {
    if (typeof entry === "string") return entry;
    if (!entry || typeof entry !== "object") return "";
    return entry[propertyName] || entry.host || entry.domain || entry.value || "";
  }

  function compileBlocklist(data = {}) {
    const extraProtectedRoots = Array.isArray(data.protectedRoots) ? data.protectedRoots : [];
    const exactHosts = new Set(
      (Array.isArray(data.exactHosts) ? data.exactHosts : [])
        .map((entry) => normalizeHostname(entryHostname(entry, "host")))
        .filter(Boolean)
    );
    const apexDomains = new Set(
      (Array.isArray(data.apexDomains) ? data.apexDomains : [])
        .map((entry) => normalizeHostname(entryHostname(entry, "domain")))
        .filter((host) => host && !isProtectedHost(host, extraProtectedRoots))
    );
    const quarantinedLegacyHosts = new Set(
      (Array.isArray(data.quarantinedLegacyHosts) ? data.quarantinedLegacyHosts : [])
        .map(normalizeHostname)
        .filter(Boolean)
    );

    // Version 1 collapsed feed URLs to registrable domains. Preserve those
    // values for audit only; they are too lossy to justify a warning or block.
    if (!data.formatVersion && Array.isArray(data.domains)) {
      data.domains
        .map(normalizeHostname)
        .filter(Boolean)
        .forEach((host) => quarantinedLegacyHosts.add(host));
    }

    return {
      formatVersion: Number(data.formatVersion || 1),
      exactHosts,
      apexDomains,
      quarantinedLegacyHosts,
      protectedRoots: extraProtectedRoots,
    };
  }

  function findMatch(value, compiled) {
    const host = normalizeHostname(value);
    if (!host || !compiled) return null;
    if (compiled.exactHosts?.has(host)) return { match: host, scope: "exact-host" };
    if (isProtectedHost(host, compiled.protectedRoots)) return null;

    const labels = host.split(".");
    const apexMatch = labels
      .map((_, index) => labels.slice(index).join("."))
      .find((candidate) => compiled.apexDomains?.has(candidate));
    return apexMatch ? { match: apexMatch, scope: "apex-domain" } : null;
  }

  function classifyFeedUrl(value, getRegistrableDomain) {
    const host = normalizeHostname(value);
    if (!host) return { skipped: true, reason: "invalid-url" };
    if (isProtectedHost(host)) return { skipped: true, reason: "protected-host", host };

    const registrable = normalizeHostname(getRegistrableDomain(host) || host);
    if (host === registrable) return { skipped: false, kind: "apex-domain", value: host };
    return { skipped: false, kind: "exact-host", value: host };
  }

  return {
    PROTECTED_ROOTS,
    PROTECTED_APEX_HOSTS,
    normalizeHostname,
    isProtectedHost,
    compileBlocklist,
    findMatch,
    classifyFeedUrl,
  };
});
