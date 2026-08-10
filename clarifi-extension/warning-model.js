(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ClariFiWarnings = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const VERSION = 1;
  const POLICY = Object.freeze({ cautionScore: 25, stopScore: 60 });
  const STATES = Object.freeze({ QUIET: "quiet", CAUTION: "caution", STOP: "stop" });
  const ACTIONS = Object.freeze({
    RETURN_TO_SAFETY: "return_to_safety",
    CLOSE_PAGE: "close_page",
    VERIFIED_DESTINATION: "verified_destination",
    ASK_TRUSTED: "ask_trusted",
  });

  function stateFor(result = {}, policy = POLICY) {
    const score = Number.isFinite(Number(result.score)) ? Number(result.score) : 0;
    if (result.level === "High" || score >= policy.stopScore) return STATES.STOP;
    if (result.level === "Medium" || score >= policy.cautionScore) return STATES.CAUTION;
    return STATES.QUIET;
  }

  function categoryFor(result = {}) {
    const signals = [
      ...(Array.isArray(result.flags) ? result.flags : []),
      ...(Array.isArray(result.urlSignals) ? result.urlSignals : []),
      ...(Array.isArray(result.textSignals) ? result.textSignals : []),
      ...(Array.isArray(result.externalSignals) ? result.externalSignals : []),
      ...(Array.isArray(result.signals) ? result.signals : []),
    ];
    const signal = signals.find((item) => item && (item.level === "High" || item.risk === "High")) || signals[0];
    return String(signal?.category || signal?.type || result.scamType || "interaction-risk")
      .toLowerCase().replace(/[^a-z0-9_-]/g, "-").slice(0, 64) || "interaction-risk";
  }

  function normalize(result = {}, options = {}) {
    const state = stateFor(result, options.policy || POLICY);
    const explanation = result.primaryRisk || options.explanation || {};
    const category = categoryFor(result);
    const trigger = String(explanation.what || explanation.title || "ClariFi noticed risk signals around this action.").slice(0, 280);
    const consequence = state === STATES.STOP
      ? "This action could put your information or money at risk."
      : state === STATES.CAUTION
        ? "Continuing could expose information, grant access, or start an unsafe download."
        : "No risky action needs your attention right now.";
    const verified = /^https:\/\//i.test(String(options.officialDestination || ""))
      ? String(options.officialDestination)
      : "";
    const recommendedAction = verified
      ? { type: ACTIONS.VERIFIED_DESTINATION, label: "Open the verified official site" }
      : state === STATES.STOP
        ? { type: ACTIONS.CLOSE_PAGE, label: "Close this page" }
        : state === STATES.CAUTION
          ? { type: ACTIONS.RETURN_TO_SAFETY, label: "Stay here and check first" }
          : { type: ACTIONS.RETURN_TO_SAFETY, label: "Continue browsing" };
    return Object.freeze({
      version: VERSION,
      state,
      headline: state === STATES.STOP ? "Stop and check this action" : state === STATES.CAUTION ? "Take a moment before continuing" : "Quiet protection is active",
      trigger,
      triggerCategory: category,
      consequence,
      recommendedAction,
      details: {
        score: Number.isFinite(Number(result.score)) ? Number(result.score) : 0,
        level: String(result.level || "Low"),
        explanation: String(explanation.action || result.recommendation || "").slice(0, 280),
      },
      officialDestination: verified || null,
    });
  }

  return { VERSION, POLICY, STATES, ACTIONS, stateFor, categoryFor, normalize };
});
