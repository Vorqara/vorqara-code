const test = require("node:test");
const assert = require("node:assert/strict");

process.env.GITHUB_APP_ID = "123456";
process.env.GITHUB_APP_SLUG = "vorqara-code";
process.env.GITHUB_APP_PRIVATE_KEY_BASE64 = Buffer.from("-----BEGIN PRIVATE KEY----- test-only-placeholder -----END PRIVATE KEY-----").toString("base64");
process.env.GITHUB_APP_STATE_SECRET = Buffer.from("vorqara-code-test-state-secret-32-bytes-minimum").toString("base64");

const { GithubAppService } = require("../apps/api/dist/integrations/github-app.service.js");

function createService() {
  const db = {
    withMembership: async (_identityId, _workspaceId, fn) => fn(async () => ({ rows: [], rowCount: 1 })),
  };
  return new GithubAppService(db);
}

const context = {
  identityId: "123e4567-e89b-42d3-a456-426614174001",
  workspaceId: "123e4567-e89b-42d3-a456-426614174002",
  workspaceName: "Test workspace",
  accountType: "personal",
  role: "owner",
  sessionExpiresAt: new Date(Date.now() + 60_000),
};

test("GitHub install URL contains signed, workspace-bound, expiring state", async () => {
  const service = createService();
  const result = await service.getInstallUrl(context);
  const url = new URL(result.url);
  assert.equal(url.hostname, "github.com");
  assert.equal(url.pathname, "/apps/vorqara-code/installations/new");
  const state = url.searchParams.get("state");
  assert.ok(state);
  const verified = service.verifyState(state);
  assert.equal(verified.identityId, context.identityId);
  assert.equal(verified.workspaceId, context.workspaceId);
  assert.ok(verified.expiresAt > Date.now());
});

test("GitHub install state rejects tampering", async () => {
  const service = new GithubAppService({});
  const state = new URL((await service.getInstallUrl(context)).url).searchParams.get("state");
  assert.ok(state);
  const [payload, signature] = state.split(".");
  assert.ok(payload && signature);
  const bytes = Buffer.from(signature, "base64url");
  bytes[0] = bytes[0] ^ 1;
  assert.throws(() => service.verifyState(payload + "." + bytes.toString("base64url")));
});

test("GitHub installation is restricted to workspace owners and admins", async () => {
  const service = new GithubAppService({});
  await assert.rejects(
    () => service.getInstallUrl({ ...context, role: "member" }),
    (error) => error.status === 403,
  );
});

test("GitHub installation token rejects malformed installation IDs before network access", async () => {
  const service = new GithubAppService({});
  await assert.rejects(
    () => service.createInstallationAccessToken("not-a-number"),
    (error) => error.status === 400,
  );
  await assert.rejects(
    () => service.createInstallationAccessToken("0"),
    (error) => error.status === 400,
  );
});
