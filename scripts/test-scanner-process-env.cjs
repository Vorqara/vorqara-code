const assert = require("node:assert/strict");
const { test } = require("node:test");

test("scanner tools receive an allowlisted environment without worker secrets", async () => {
  const { buildScannerProcessEnv } = await import("../workers/scanner/dist/runtime-env.js");
  const source = {
    PATH: "/trusted/bin",
    HOME: "/worker/home",
    TMPDIR: "/worker/tmp",
    LANG: "C.UTF-8",
    SCANNER_API_TOKEN: "worker-api-secret",
    REPOSITORY_ACCESS_TOKEN: "repository-secret",
    GIT_ASKPASS: "/tmp/askpass",
    GITHUB_APP_PRIVATE_KEY: "private-key",
    GITLAB_CLIENT_SECRET: "oauth-secret",
    DATABASE_URL: "postgres://secret",
    AWS_SECRET_ACCESS_KEY: "cloud-secret",
  };
  const env = buildScannerProcessEnv(source);
  assert.equal(env.PATH, "/trusted/bin");
  assert.equal(env.HOME, "/worker/home");
  assert.equal(env.TMPDIR, "/worker/tmp");
  assert.equal(env.LANG, "C.UTF-8");
  for (const key of [
    "SCANNER_API_TOKEN", "REPOSITORY_ACCESS_TOKEN", "GIT_ASKPASS",
    "GITHUB_APP_PRIVATE_KEY", "GITLAB_CLIENT_SECRET", "DATABASE_URL",
    "AWS_SECRET_ACCESS_KEY",
  ]) assert.equal(env[key], undefined, key + " must not reach scanner processes");
  assert.equal(env.CI, "1");
  assert.equal(env.GIT_TERMINAL_PROMPT, "0");
});

test("Git checkout receives only its one-job repository credential, not worker secrets", async () => {
  const { buildGitProcessEnv } = await import("../workers/scanner/dist/runtime-env.js");
  const source = {
    PATH: "/trusted/bin",
    HOME: "/worker/home",
    SCANNER_API_TOKEN: "worker-api-secret",
    GITHUB_APP_PRIVATE_KEY: "private-key",
    DATABASE_URL: "postgres://secret",
    GITLAB_CLIENT_SECRET: "oauth-secret",
  };
  const env = buildGitProcessEnv(source, {
    askpass: "/tmp/job-askpass",
    provider: "gitlab",
    repositoryToken: "one-job-repository-token",
  });
  assert.equal(env.GIT_ASKPASS, "/tmp/job-askpass");
  assert.equal(env.SCANNER_GIT_PROVIDER, "gitlab");
  assert.equal(env.REPOSITORY_ACCESS_TOKEN, "one-job-repository-token");
  for (const key of ["SCANNER_API_TOKEN", "GITHUB_APP_PRIVATE_KEY", "DATABASE_URL", "GITLAB_CLIENT_SECRET"]) {
    assert.equal(env[key], undefined, key + " must not reach Git checkout");
  }
});

test("scanner environment has safe defaults when optional runtime variables are absent", async () => {
  const { buildScannerProcessEnv } = await import("../workers/scanner/dist/runtime-env.js");
  const env = buildScannerProcessEnv({});
  assert.ok(env.PATH);
  assert.equal(env.HOME, "/tmp");
  assert.equal(env.TMPDIR, "/tmp");
  assert.equal(env.PYTHONNOUSERSITE, "1");
  assert.equal(env.PYTHONDONTWRITEBYTECODE, "1");
});
