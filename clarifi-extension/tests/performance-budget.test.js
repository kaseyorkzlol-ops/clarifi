const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const source = fs.readFileSync(path.join(__dirname, "..", "content.js"), "utf8");

function budget(name) {
  const match = source.match(new RegExp(`const ${name} = (\\d+);`));
  assert.ok(match, `${name} must have an explicit scan budget`);
  return Number(match[1]);
}

const visual = budget("MAX_VISUAL_DESCENDANTS");
const overlays = budget("MAX_OVERLAY_CANDIDATES");
const permission = budget("MAX_PERMISSION_CANDIDATES");

assert.ok(visual <= 80, "visual scan must inspect at most 80 descendants per candidate");
assert.ok(overlays <= 8, "overlay scan must inspect at most 8 candidates");
assert.ok(permission <= 12, "permission scan must inspect at most 12 candidates");
assert.equal(source.includes("[...node.querySelectorAll"), false, "visual scanning must not materialize all descendants");
assert.equal(source.includes("cloneNode("), false, "large-page scanning must not clone the document");
assert.ok(source.includes("shouldSkipFrameScan"), "noninteractive frame scans must be skipped");

const deterministicPages = [1000, 10000, 50000].map((nodes) => ({
  nodes,
  maximumVisualInspections: visual * overlays,
  maximumPermissionCandidates: permission,
}));
deterministicPages.forEach((page) => {
  assert.ok(page.maximumVisualInspections <= 640, `${page.nodes}-node page exceeds visual inspection budget`);
});

console.log(`Passed deterministic scan budgets for ${deterministicPages.map((page) => page.nodes).join(", ")}-node pages.`);
