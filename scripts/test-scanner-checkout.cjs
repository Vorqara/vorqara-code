const assert = require("node:assert/strict");
const { test } = require("node:test");
const { validateCloneUrl } = require("../workers/scanner/dist/checkout.js");
const { parseGitTreeBudget } = require("../workers/scanner/dist/checkout-budget.js");

test("accepts canonical GitHub HTTPS clone URLs", () => {
  assert.equal(validateCloneUrl("github", "https://github.com/acme/app.git"), "https://github.com/acme/app.git");
});
test("accepts GitLab subgroup HTTPS clone URLs only on configured instance", () => {
  assert.equal(validateCloneUrl("gitlab", "https://gitlab.com/group/subgroup/app.git"), "https://gitlab.com/group/subgroup/app.git");
  assert.equal(validateCloneUrl("gitlab", "https://git.example.test/group/app.git", "https://git.example.test"), "https://git.example.test/group/app.git");
});
test("rejects clone URLs with credentials, redirects, query, non-HTTPS or untrusted hosts", () => {
  for (const url of [
    "http://gitlab.com/group/app.git",
    "https://user:pass@gitlab.com/group/app.git",
    "https://gitlab.com.evil.test/group/app.git",
    "https://gitlab.com/group/app.git?token=secret",
    "https://gitlab.com/group/../secret.git",
  ]) assert.throws(() => validateCloneUrl("gitlab", url));
  assert.throws(() => validateCloneUrl("github", "https://gitlab.com/group/app.git"));
});


test("preflights Git tree file count and total blob bytes before checkout", () => {
  const tree = [
    "100644 blob abcdef 12\\tsrc/app.ts",
    "100755 blob bcdefa 20\\tbin/run",
    "120000 blob cdefab 5\\tlink",
  ].join("\\0") + "\\0";
  assert.deepEqual(parseGitTreeBudget(tree), { files: 3, bytes: 37 });
});

test("rejects oversized trees before repository blobs are materialized", () => {
  const tree = [
    "100644 blob abcdef 600\\tlarge.bin",
  ].join("\\0") + "\\0";
  assert.throws(() => parseGitTreeBudget(tree, 50_000, 512), /size limits/);
  const tooMany = [
    "100644 blob abcdef 1\\ta",
    "100644 blob bcdefa 1\\tb",
  ].join("\\0") + "\\0";
  assert.throws(() => parseGitTreeBudget(tooMany, 1, 512), /size limits/);
});

test("rejects malformed tree records and submodules rather than silently omitting them", () => {
  assert.throws(() => parseGitTreeBudget("not-a-tree-record"), /malformed/);
  assert.throws(() => parseGitTreeBudget("160000 commit abcdef -\\tvendor/library\\0"), /submodules/);
});

test("rejects unsafe size limits", () => {
  assert.throws(() => parseGitTreeBudget("", 0, 100));
  assert.throws(() => parseGitTreeBudget("", 100, Number.POSITIVE_INFINITY));
});
