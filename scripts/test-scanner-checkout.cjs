const assert = require("node:assert/strict");
const { test } = require("node:test");
const { validateCloneUrl } = require("../workers/scanner/dist/checkout.js");
const { createWorkerIdentity } = require("../workers/scanner/dist/worker-identity.js");

test("worker identities are unique per process and not configured from a stable environment name", () => {
  const first = createWorkerIdentity();
  const second = createWorkerIdentity();
  assert.match(first, /^scanner-[0-9a-f-]{36}$/);
  assert.match(second, /^scanner-[0-9a-f-]{36}$/);
  assert.notEqual(first, second);
});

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
