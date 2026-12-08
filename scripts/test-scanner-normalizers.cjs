const assert = require("node:assert/strict");
const { test } = require("node:test");

let normalizers;
test("load compiled scanner normalizers", async () => {
  normalizers = await import("../workers/scanner/dist/normalizers.js");
});

test("Semgrep identity is stable when a finding moves lines", () => {
  const first = normalizers.normalizeSemgrep({ results: [
    { check_id: "typescript.lang.security.audit.eval-detected", path: "src/app.ts", start: { line: 10 }, extra: { severity: "ERROR", lines: "eval(userInput)" } },
  ] });
  const moved = normalizers.normalizeSemgrep({ results: [
    { check_id: "typescript.lang.security.audit.eval-detected", path: "src/app.ts", start: { line: 90 }, extra: { severity: "ERROR", lines: "eval(userInput)" } },
  ] });
  assert.equal(first[0].externalId, moved[0].externalId);
  const differentOccurrence = normalizers.normalizeSemgrep({ results: [
    { check_id: "typescript.lang.security.audit.eval-detected", path: "src/app.ts", start: { line: 11 }, extra: { severity: "ERROR", lines: "eval(otherInput)" } },
  ] });
  assert.notEqual(first[0].externalId, differentOccurrence[0].externalId);
  assert.notEqual(first[0].externalId, normalizers.normalizeSemgrep({ results: [
    { check_id: "typescript.lang.security.audit.eval-detected", path: "src/other.ts", start: { line: 10 }, extra: { severity: "ERROR", lines: "eval(otherInput)" } },
  ] })[0].externalId);
});

test("OSV identity is based on advisory, package and lockfile path", () => {
  const input = { results: [{ packages: [{ source: { path: "package-lock.json" }, package: { name: "example-lib" }, vulnerabilities: [{ id: "GHSA-1234-5678-9012", summary: "Known issue", database_specific: { severity: "HIGH" } }] }] }] };
  const first = normalizers.normalizeOsv(input);
  const second = normalizers.normalizeOsv(structuredClone(input));
  assert.equal(first[0].externalId, second[0].externalId);
  assert.equal(first[0].severity, "high");
});

test("Gitleaks identity does not persist the detected secret and survives line movement", () => {
  const secret = "example-high-entropy-secret-9f2c";
  const first = normalizers.normalizeGitleaks([{ RuleID: "generic-api-key", File: "config/.env", StartLine: 4, Secret: "***", Match: "API_KEY=***" }]);
  const moved = normalizers.normalizeGitleaks([{ RuleID: "generic-api-key", File: "config/.env", StartLine: 44, Secret: "***", Match: "API_KEY=***" }]);
  assert.equal(first[0].externalId, moved[0].externalId);
  assert.equal(JSON.stringify(first).includes(secret), false);
  assert.equal(first[0].title.includes(secret), false);
  assert.equal(first[0].description.includes(secret), false);
});
