(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ClariFiFeatures = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const DEFAULTS = Object.freeze({
    calmIntervention: true,
    connectedAi: false,
    remoteTelemetry: false,
    privacySafeAnalytics: true,
    accountFeatures: false,
    billing: false,
  });

  function isEnabled(name) {
    return DEFAULTS[name] === true;
  }

  return { DEFAULTS, isEnabled };
});
