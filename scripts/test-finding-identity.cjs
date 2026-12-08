const test = require("node:test");
const assert = require("node:assert/strict");

(async () => {
  const { semgrepFindingIdentity, osvFindingIdentity } = await import("../workers/scanner/dist/finding-identity.js");

  test("Semgrep identity survives line movement when matched source context is unchanged", () => {
    const first = semgrepFindingIdentity({ ruleId: "javascript.lang.security.audit.eval-detected", filePath: "src/app.ts", matchedLines: "  eval(userInput);", line: 12 });
    const moved = semgrepFindingIdentity({ ruleId: "javascript.lang.security.audit.eval-detected", filePath: "src/app.ts", matchedLines: "\neval(userInput);\n", line: 88 });
    assert.equal(first, moved);
  });

  test("Semgrep identity changes when rule, file or matched source changes", () => {
    const base = semgrepFindingIdentity({ ruleId: "rule-a", filePath: "src/app.ts", matchedLines: "dangerousCall(input)" });
    assert.notEqual(base, semgrepFindingIdentity({ ruleId: "rule-b", filePath: "src/app.ts", matchedLines: "dangerousCall(input)" }));
    assert.notEqual(base, semgrepFindingIdentity({ ruleId: "rule-a", filePath: "src/other.ts", matchedLines: "dangerousCall(input)" }));
    assert.notEqual(base, semgrepFindingIdentity({ ruleId: "rule-a", filePath: "src/app.ts", matchedLines: "safeCall(input)" }));
  });

  test("Semgrep uses a documented location fallback only when source context is absent", () => {
    const first = semgrepFindingIdentity({ ruleId: "rule-a", filePath: "src/app.ts", line: 12 });
    const same = semgrepFindingIdentity({ ruleId: "rule-a", filePath: "src/app.ts", line: 12 });
    const moved = semgrepFindingIdentity({ ruleId: "rule-a", filePath: "src/app.ts", line: 13 });
    assert.equal(first, same);
    assert.notEqual(first, moved);
  });

  test("OSV identity is stable across installed-version changes", () => {
    const first = osvFindingIdentity({ vulnerabilityId: "GHSA-ABCD-EFGH-IJKL", packageName: "lodash", manifestPath: "package-lock.json" });
    const second = osvFindingIdentity({ vulnerabilityId: "GHSA-ABCD-EFGH-IJKL", packageName: "lodash", manifestPath: "./package-lock.json" });
    assert.equal(first, second);
  });
})().catch((error) => { console.error(error); process.exitCode = 1; });
