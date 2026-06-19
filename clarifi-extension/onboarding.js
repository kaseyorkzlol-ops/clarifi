const CONFIG_KEYS = {
  safeBrowsingKey: "clarifiSafeBrowsingKey",
  backendUrl: "clarifiBackendUrl",
  userToken: "clarifiUserToken",
};

function setLayer(id, active, detail) {
  const status = document.getElementById(`${id}-status`);
  const description = document.getElementById(`${id}-detail`);
  status.textContent = active ? "Active" : "Optional";
  status.className = `status ${active ? "active" : "inactive"}`;
  description.textContent = detail;
}

chrome.storage.local.get(Object.values(CONFIG_KEYS), (config) => {
  const safeBrowsing = Boolean(config[CONFIG_KEYS.safeBrowsingKey]);
  const backendUrl = String(config[CONFIG_KEYS.backendUrl] || "https://clarifihq.com").trim();
  const userToken = Boolean(config[CONFIG_KEYS.userToken]);

  setLayer(
    "safe-browsing",
    safeBrowsing,
    safeBrowsing
      ? "Live Google Safe Browsing lookups are enabled."
      : "Not configured. Local heuristics and the bundled threat list remain active."
  );
  let reputationHost = "";
  try {
    reputationHost = new URL(backendUrl).hostname;
  } catch (_) {}
  setLayer(
    "reputation",
    Boolean(reputationHost && userToken),
    reputationHost && userToken
      ? `Hostname reputation uses ${reputationHost}.`
      : "Not connected. Add an account token in Settings to enable live reputation lookups."
  );
  setLayer(
    "blocklist",
    Boolean(reputationHost && userToken),
    reputationHost && userToken
      ? "Your account blocklist is connected."
      : "Connect an account token in Settings to use a personal blocklist."
  );
});

document.getElementById("close-page").addEventListener("click", () => window.close());
