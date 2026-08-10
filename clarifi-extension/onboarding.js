const demoWarning = document.getElementById("demo-warning");
const DEMO_RESULTS = {
  quiet: { score: 0, level: "Low", primaryRisk: { what: "No risky action is present in this ordinary-page simulation." } },
  caution: { score: 35, level: "Medium", primaryRisk: { what: "This simulation asks for sensitive information on an unfamiliar page.", action: "Verify the destination before entering anything." } },
  stop: { score: 78, level: "High", pageType: "permission_trap", primaryRisk: { what: "This fake CAPTCHA simulation tells you to enable notifications to prove you are human.", action: "Do not click Allow. Close the page instead." } },
};

function renderDemo(state) {
  const warning = ClariFiWarnings.normalize(DEMO_RESULTS[state]);
  demoWarning.className = `demo-warning ${warning.state}`;
  demoWarning.replaceChildren();
  const title = document.createElement("strong");
  title.textContent = warning.headline;
  const trigger = document.createElement("p");
  trigger.textContent = warning.trigger;
  const consequence = document.createElement("p");
  consequence.textContent = warning.consequence;
  const action = document.createElement("span");
  action.textContent = warning.recommendedAction.label;
  demoWarning.append(title, trigger, consequence, action);
  demoWarning.focus({ preventScroll: true });
}

document.querySelectorAll("[data-demo-state]").forEach((button) => {
  button.addEventListener("click", () => renderDemo(button.dataset.demoState));
});
document.getElementById("close-page").addEventListener("click", () => window.close());
renderDemo("caution");
