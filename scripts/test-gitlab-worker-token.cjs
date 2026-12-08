const assert = require("node:assert/strict");
const { test } = require("node:test");
process.env.GITLAB_BASE_URL = "https://gitlab.com";
process.env.GITLAB_CLIENT_ID = "gitlab-test-client";
process.env.GITLAB_CLIENT_SECRET = "gitlab-test-secret";
process.env.GITLAB_OAUTH_CALLBACK_URL = "https://api.example.test/api/integrations/gitlab/callback";
process.env.GITLAB_STATE_SECRET_BASE64 = Buffer.from("vorqara-gitlab-state-secret-at-least-32-bytes").toString("base64");
process.env.GITLAB_TOKEN_ENCRYPTION_KEY_BASE64 = Buffer.alloc(32, 7).toString("base64");
const { GitlabIntegrationService, encrypt, decrypt } = require("../apps/api/dist/integrations/gitlab-integration.service.js");
const tenantId = "10000000-0000-4000-8000-000000000001";
const connectionId = "94000000-0000-4000-8000-000000000001";
const key = Buffer.alloc(32, 7);

test("worker token lookup is tenant- and connection-scoped and decrypts only in memory", async () => {
  const statements = [];
  const db = { withTenant: async (tenant, fn) => {
    assert.equal(tenant, tenantId);
    return fn(async (sql, params) => {
      statements.push({ sql, params });
      return { rows: [{ id: connectionId, instance_url: "https://gitlab.com",
        access_token_cipher: encrypt("short-lived-access-token", key),
        refresh_token_cipher: encrypt("refresh-token", key),
        token_expires_at: new Date(Date.now() + 3600000) }] };
    });
  }};
  const token = await new GitlabIntegrationService(db).workerAccessToken(tenantId, connectionId);
  assert.equal(token, "short-lived-access-token");
  assert.match(statements[0].sql, /tenant_id=\$1 AND id=\$2 AND status='active' FOR UPDATE/);
  assert.deepEqual(statements[0].params, [tenantId, connectionId]);
});

test("worker refresh rotates encrypted GitLab credentials without persisting plaintext", async () => {
  const statements = [];
  const db = { withTenant: async (_tenant, fn) => fn(async (sql, params) => {
    statements.push({ sql, params });
    if (sql.startsWith("SELECT id,instance_url")) return { rows: [{
      id: connectionId, instance_url: "https://gitlab.com",
      access_token_cipher: encrypt("expired-access-token", key),
      refresh_token_cipher: encrypt("old-refresh-token", key),
      token_expires_at: new Date(Date.now() - 1000),
    }]};
    return { rows: [] };
  })};
  const originalFetch = global.fetch;
  let requestedUrl = "";
  global.fetch = async (url, init) => {
    requestedUrl = String(url);
    assert.equal(new URLSearchParams(init.body).get("refresh_token"), "old-refresh-token");
    return new Response(JSON.stringify({ access_token: "new-access-token", refresh_token: "new-refresh-token", expires_in: 3600 }), { status: 200 });
  };
  try {
    const token = await new GitlabIntegrationService(db).workerAccessToken(tenantId, connectionId);
    assert.equal(token, "new-access-token");
    assert.equal(requestedUrl, "https://gitlab.com/oauth/token");
    const update = statements.find((entry) => entry.sql.startsWith("UPDATE app.gitlab_connections"));
    assert.ok(update);
    assert.equal(decrypt(update.params[2], key), "new-access-token");
    assert.equal(decrypt(update.params[3], key), "new-refresh-token");
    assert.equal(Buffer.isBuffer(update.params[2]), true);
  } finally { global.fetch = originalFetch; }
});
