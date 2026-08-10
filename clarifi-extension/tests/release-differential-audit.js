const fs = require("node:fs");
const path = require("node:path");
const benchmark = require("./benchmark-runner.js");

function loadScorer(modulePath) {
  const resolved = path.resolve(modulePath);
  delete require.cache[resolved];
  return require(resolved);
}

function label(level) {
  return level === "High" ? "high" : level === "Medium" ? "caution" : "low";
}

function evaluate(scoring, testCase) {
  const fixture = path.join(__dirname, "..", "fixtures", "benchmark", testCase.file);
  const html = fs.readFileSync(fixture, "utf8");
  const localText = benchmark.stripHtml(html);
  const result = scoring.scoreInteractionRisk({ ...testCase.input, localText, pageText: localText, dom: html });
  return { id: testCase.id, expected: testCase.expected, actual: label(result.level), score: result.score };
}

const baselinePath = process.argv[2];
const candidatePath = process.argv[3] || path.join(__dirname, "..", "scoring.js");
if (!baselinePath) throw new Error("Usage: node release-differential-audit.js <baseline-scoring.js> [candidate-scoring.js]");

const baseline = loadScorer(baselinePath);
const candidate = loadScorer(candidatePath);
const baselineRows = benchmark.cases.map((testCase) => evaluate(baseline, testCase));
const candidateRows = benchmark.cases.map((testCase) => evaluate(candidate, testCase));
const candidateById = new Map(candidateRows.map((row) => [row.id, row]));
const changes = baselineRows.map((before) => ({ before, after: candidateById.get(before.id) })).filter(({ before, after }) => before.actual !== after.actual || before.score !== after.score);
const regressions = changes.filter(({ before, after }) => before.actual === before.expected && after.actual !== after.expected);
const improvements = changes.filter(({ before, after }) => before.actual !== before.expected && after.actual === after.expected);
const exact = (rows) => rows.filter((row) => row.actual === row.expected).length;
const payload = {
  cases: benchmark.cases.length,
  baselineExact: exact(baselineRows),
  candidateExact: exact(candidateRows),
  improvements: improvements.map(({ before, after }) => ({ id: before.id, expected: before.expected, baseline: before.actual, candidate: after.actual })),
  regressions: regressions.map(({ before, after }) => ({ id: before.id, expected: before.expected, baseline: before.actual, candidate: after.actual })),
  changedCases: changes.length,
};
console.log(JSON.stringify(payload, null, 2));
if (regressions.length) process.exitCode = 1;
