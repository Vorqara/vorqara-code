const assert = require("node:assert/strict");
const { test } = require("node:test");
const { execFileSync } = require("node:child_process");
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { validateCloneUrl } = require("../workers/scanner/dist/checkout.js");
const { createWorkerIdentity } = require("../workers/scanner/dist/worker-identity.js");
const { parseGitTreeFileCount } = require("../workers/scanner/dist/checkout-budget.js");
const { classifyScanFailure } = require("../workers/scanner/dist/failure-codes.js");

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


test("preflights Git tree file count before blob materialization", () => {
  const tree = [
    "100644 blob abcdef\tsrc/app.ts",
    "100755 blob bcdefa\tbin/run",
    "120000 blob cdefab\tlink",
  ].join("\0") + "\0";
  assert.equal(parseGitTreeFileCount(tree), 3);
});

test("rejects excessive file counts before repository blobs are materialized", () => {
  const tree = [
    "100644 blob abcdef\ta",
    "100644 blob bcdefa\tb",
  ].join("\0") + "\0";
  assert.throws(() => parseGitTreeFileCount(tree, 1), /file-count limit/);
});

test("rejects malformed tree records and submodules rather than silently omitting them", () => {
  assert.throws(() => parseGitTreeFileCount("not-a-tree-record"), /malformed/);
  assert.throws(() => parseGitTreeFileCount("160000 commit abcdef\tvendor/library\0"), /submodules/);
});

test("rejects unsafe file-count limits", () => {
  assert.throws(() => parseGitTreeFileCount("", 0));
  assert.throws(() => parseGitTreeFileCount("", Number.POSITIVE_INFINITY));
});



test("classifies checkout failures without exposing raw errors", () => {
  assert.equal(classifyScanFailure(new Error("Repository checkout failed")), "checkout_failed");
  assert.equal(classifyScanFailure(new Error("Repository checkout failed: partial clone filtering is required")), "checkout_failed");
  assert.equal(classifyScanFailure(new Error("Repository checkout failed: source tree preflight unavailable")), "checkout_failed");
});

test("classifies repository size and file-count limits distinctly", () => {
  assert.equal(classifyScanFailure(new Error("Repository exceeds the scanner file-count limit")), "resource_limit_exceeded");
  assert.equal(classifyScanFailure(new Error("Repository exceeds the scanner source size limits")), "resource_limit_exceeded");
});

test("maps unknown and non-Error failures to a generic safe code", () => {
  assert.equal(classifyScanFailure(new Error("private repository URL and secret")), "scanner_execution_failed");
  assert.equal(classifyScanFailure("raw repository-controlled error"), "scanner_execution_failed");
});

test("blobless Git tree enumeration does not materialize repository blobs", (t) => {
  const root = mkdtempSync(join(tmpdir(), "vorqara-git-preflight-"));
  const bare = join(root, "remote.git");
  const source = join(root, "source");
  const checkout = join(root, "checkout");
  const git = (cwd, args, env = {}) => execFileSync("git", args, {
    cwd, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"],
  }).toString();
  try {
    execFileSync("git", ["init", "--quiet", "--bare", "-b", "main", bare]);
    execFileSync("git", ["init", "--quiet", "-b", "main", source]);
    execFileSync("git", ["config", "uploadpack.allowFilter", "true"], { cwd: bare });
    writeFileSync(join(source, "README.md"), "fixture source content\n");
    execFileSync("git", ["add", "README.md"], { cwd: source });
    execFileSync("git", ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "--quiet", "-m", "fixture"], { cwd: source });
    execFileSync("git", ["remote", "add", "origin", "file://" + bare], { cwd: source });
    execFileSync("git", ["push", "--quiet", "origin", "main"], { cwd: source });

    execFileSync("git", ["init", "--quiet", checkout]);
    execFileSync("git", ["remote", "add", "origin", "file://" + bare], { cwd: checkout });
    execFileSync("git", ["config", "remote.origin.promisor", "true"], { cwd: checkout });
    execFileSync("git", ["config", "remote.origin.partialclonefilter", "blob:none"], { cwd: checkout });
    git(checkout, ["-c", "protocol.version=2", "fetch", "--filter=blob:none", "--depth=1", "--no-tags", "origin", "main"]);

    const tree = git(checkout, ["ls-tree", "-r", "-z", "FETCH_HEAD"]);
    assert.equal(parseGitTreeFileCount(tree), 1);
    const metadata = tree.split("\0")[0].split("\t")[0].split(/\s+/);
    const blobId = metadata[2];
    assert.ok(blobId);
    assert.throws(
      () => execFileSync("git", ["cat-file", "-e", blobId], {
        cwd: checkout, env: { ...process.env, GIT_NO_LAZY_FETCH: "1" }, stdio: "ignore",
      }),
      "tree enumeration must not fetch blob contents",
    );

    git(checkout, ["checkout", "--force", "--detach", "FETCH_HEAD"]);
    assert.equal(readFileSync(join(checkout, "README.md"), "utf8"), "fixture source content\n");
  } catch (error) {
    if (error && typeof error === "object" && "stderr" in error) {
      const stderr = Buffer.from(error.stderr || "").toString();
      if (/filtering not recognized|does not support.*filter/i.test(stderr)) {
        t.skip("Installed Git file transport does not support partial-clone filtering");
        return;
      }
    }
    throw error;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
