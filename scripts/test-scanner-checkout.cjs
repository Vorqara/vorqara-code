const assert = require("node:assert/strict");
const { test } = require("node:test");
const { validateCloneUrl } = require("../workers/scanner/dist/checkout.js");
const { parseGitTreeFileCount } = require("../workers/scanner/dist/checkout-budget.js");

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


test("preflights Git tree file count before blob materialization", () => {
  const tree = [
    "100644 blob abcdef\\tsrc/app.ts",
    "100755 blob bcdefa\\tbin/run",
    "120000 blob cdefab\\tlink",
  ].join("\\0") + "\\0";
  assert.equal(parseGitTreeFileCount(tree), 3);
});

test("rejects excessive file counts before repository blobs are materialized", () => {
  const tree = [
    "100644 blob abcdef\\ta",
    "100644 blob bcdefa\\tb",
  ].join("\\0") + "\\0";
  assert.throws(() => parseGitTreeFileCount(tree, 1), /file-count limit/);
});

test("rejects malformed tree records and submodules rather than silently omitting them", () => {
  assert.throws(() => parseGitTreeFileCount("not-a-tree-record"), /malformed/);
  assert.throws(() => parseGitTreeFileCount("160000 commit abcdef\\tvendor/library\\0"), /submodules/);
});

test("rejects unsafe file-count limits", () => {
  assert.throws(() => parseGitTreeFileCount("", 0));
  assert.throws(() => parseGitTreeFileCount("", Number.POSITIVE_INFINITY));
});
