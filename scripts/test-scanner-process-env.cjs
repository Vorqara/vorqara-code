const assert = require("node:assert/strict");
const { test } = require("node:test");

const isolated = { home: "/job/home", temp: "/job/tmp" };

test("scanner tools receive isolated home and temp paths and no worker secrets", async () => {
  const { buildScannerProcessEnv } = await import("../workers/scanner/dist/runtime-env.js");
  const source = {
    PATH: "/trusted/bin", HOME: "/worker/home", TMPDIR: "/worker/tmp",
    TEMP: "/worker/temp", TMP: "/worker/tmp2", LANG: "C.UTF-8",
    SCANNER_API_TOKEN: "worker-api-secret", REPOSITORY_ACCESS_TOKEN: "repository-secret",
    GIT_ASKPASS: "/tmp/askpass", GITHUB_APP_PRIVATE_KEY: "private-key",
    GITLAB_CLIENT_SECRET: "oauth-secret", DATABASE_URL: "postgres://secret",
    AWS_SECRET_ACCESS_KEY: "cloud-secret",
  };
  const env = buildScannerProcessEnv(source, isolated);
  assert.equal(env.PATH, "/trusted/bin");
  assert.equal(env.HOME, isolated.home);
  assert.equal(env.TMPDIR, isolated.temp);
  assert.equal(env.TEMP, isolated.temp);
  assert.equal(env.TMP, isolated.temp);
  assert.equal(env.LANG, "C.UTF-8");
  for (const key of [
    "SCANNER_API_TOKEN", "REPOSITORY_ACCESS_TOKEN", "GIT_ASKPASS",
    "GITHUB_APP_PRIVATE_KEY", "GITLAB_CLIENT_SECRET", "DATABASE_URL",
    "AWS_SECRET_ACCESS_KEY",
  ]) assert.equal(env[key], undefined, key + " must not reach scanner processes");
  assert.equal(env.CI, "1");
  assert.equal(env.GIT_TERMINAL_PROMPT, "0");
});

test("Git checkout receives isolated config paths and only its one-job repository credential", async () => {
  const { buildGitProcessEnv } = await import("../workers/scanner/dist/runtime-env.js");
  const source = {
    PATH: "/trusted/bin", HOME: "/worker/home", TMPDIR: "/worker/tmp",
    SCANNER_API_TOKEN: "worker-api-secret", GITHUB_APP_PRIVATE_KEY: "private-key",
    DATABASE_URL: "postgres://secret", GITLAB_CLIENT_SECRET: "oauth-secret",
  };
  const env = buildGitProcessEnv(source, isolated, {
    askpass: "/job/git-askpass", provider: "gitlab",
    repositoryToken: "one-job-repository-token",
  });
  assert.equal(env.HOME, isolated.home);
  assert.equal(env.TMPDIR, isolated.temp);
  assert.equal(env.GIT_CONFIG_NOSYSTEM, "1");
  assert.equal(env.GIT_CONFIG_GLOBAL, "/dev/null");
  assert.equal(env.GIT_ASKPASS, "/job/git-askpass");
  assert.equal(env.SCANNER_GIT_PROVIDER, "gitlab");
  assert.equal(env.REPOSITORY_ACCESS_TOKEN, "one-job-repository-token");
  for (const key of ["SCANNER_API_TOKEN", "GITHUB_APP_PRIVATE_KEY", "DATABASE_URL", "GITLAB_CLIENT_SECRET"]) {
    assert.equal(env[key], undefined, key + " must not reach Git checkout");
  }
});


test("scanner worker identities are unique for each process lifetime", async () => {
  const { createWorkerIdentity } = await import("../workers/scanner/dist/worker-identity.js");
  const first = createWorkerIdentity();
  const second = createWorkerIdentity();
  assert.match(first, /^scanner-[0-9a-f-]{36}$/);
  assert.match(second, /^scanner-[0-9a-f-]{36}$/);
  assert.notEqual(first, second);
});
