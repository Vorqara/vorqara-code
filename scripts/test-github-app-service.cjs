const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, createHmac, generateKeyPairSync } = require("node:crypto");

const keyPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
const privateKeyPem = keyPair.privateKey.export({ type: "pkcs8", format: "pem" });

process.env.GITHUB_APP_ID = "123456";
process.env.GITHUB_APP_SLUG = "vorqara-code";
process.env.GITHUB_APP_PRIVATE_KEY_BASE64 = Buffer.from(privateKeyPem).toString("base64");
process.env.GITHUB_APP_CLIENT_ID = "test-github-client-id";
process.env.GITHUB_APP_CLIENT_SECRET = "test-github-client-secret";
process.env.GITHUB_APP_OAUTH_CALLBACK_URL = "https://api.example.test/api/integrations/github/oauth/callback";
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
  const service = createService();
  const state = new URL((await service.getInstallUrl(context)).url).searchParams.get("state");
  assert.ok(state);
  const [payload, signature] = state.split(".");
  assert.ok(payload && signature);
  const bytes = Buffer.from(signature, "base64url");
  bytes[0] = bytes[0] ^ 1;
  assert.throws(() => service.verifyState(payload + "." + bytes.toString("base64url")));
});

test("GitHub installation is restricted to workspace owners and admins", async () => {
  const service = createService();
  await assert.rejects(
    () => service.getInstallUrl({ ...context, role: "member" }),
    (error) => error.status === 403,
  );
});

test("GitHub installation token rejects malformed installation IDs before network access", async () => {
  const service = createService();
  await assert.rejects(
    () => service.createInstallationAccessToken("not-a-number"),
    (error) => error.status === 400,
  );
  await assert.rejects(
    () => service.createInstallationAccessToken("0"),
    (error) => error.status === 400,
  );
});


test("GitHub install URL requires OAuth configuration and returns signed workspace state", async () => {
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

test("GitHub installation OAuth uses signed state and PKCE S256", async () => {
  const service = createService();
  const setupState = new URL((await service.getInstallUrl(context)).url).searchParams.get("state");
  const authorization = await service.beginInstallationAuthorization(context, {
    installationId: "987654321",
    setupAction: "install",
    setupState,
  });
  const url = new URL(authorization.url);
  assert.equal(url.origin, "https://github.com");
  assert.equal(url.pathname, "/login/oauth/authorize");
  assert.equal(url.searchParams.get("client_id"), "test-github-client-id");
  assert.equal(url.searchParams.get("redirect_uri"), process.env.GITHUB_APP_OAUTH_CALLBACK_URL);
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.equal(
    url.searchParams.get("code_challenge"),
    createHash("sha256").update(authorization.codeVerifier).digest("base64url"),
  );
  const [payload, signature] = url.searchParams.get("state").split(".");
  const expected = createHmac("sha256", Buffer.from(process.env.GITHUB_APP_STATE_SECRET, "base64"))
    .update(payload).digest("base64url");
  assert.equal(signature, expected);
  const stateData = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  assert.equal(stateData.identityId, context.identityId);
  assert.equal(stateData.workspaceId, context.workspaceId);
  assert.equal(stateData.installationId, "987654321");
  assert.equal(stateData.setupAction, "install");
});

test("GitHub installation OAuth rejects workspace switching before redirect", async () => {
  const service = createService();
  const setupState = new URL((await service.getInstallUrl(context)).url).searchParams.get("state");
  await assert.rejects(
    () => service.beginInstallationAuthorization(
      { ...context, workspaceId: "123e4567-e89b-42d3-a456-426614174099" },
      { installationId: "987654321", setupAction: "install", setupState },
    ),
    (error) => error.status === 403,
  );
});

test("GitHub installation completes only after OAuth actor can access the installation", async () => {
  const auditCalls = [];
  const db = {
    withMembership: async (_identityId, _workspaceId, fn) => fn(async (sql, params) => {
      if (sql.includes("INSERT INTO app.audit_log")) auditCalls.push(params);
      if (sql.includes("INSERT INTO app.repositories")) return { rows: [{ id: "123e4567-e89b-42d3-a456-426614174099" }], rowCount: 1 };
      return { rows: [], rowCount: 1 };
    }),
  };
  const service = new GithubAppService(db);
  const setupState = new URL((await service.getInstallUrl(context)).url).searchParams.get("state");
  const authorization = await service.beginInstallationAuthorization(context, {
    installationId: "987654321", setupAction: "install", setupState,
  });
  const oauthState = new URL(authorization.url).searchParams.get("state");
  const originalFetch = global.fetch;
  const calls = [];
  global.fetch = async (url, init = {}) => {
    const target = String(url);
    calls.push({ target, method: init.method ?? "GET", body: init.body });
    let payload;
    if (target === "https://github.com/login/oauth/access_token") {
      assert.ok(String(init.body).includes("code_verifier=" + authorization.codeVerifier));
      payload = { access_token: "ghu_synthetic_user_access_token" };
    } else if (target === "https://api.github.com/user") {
      payload = { id: 445566, login: "verified-installer" };
    } else if (target.startsWith("https://api.github.com/user/installations?")) {
      payload = { total_count: 1, installations: [{ id: 987654321 }] };
    } else if (target === "https://api.github.com/app/installations/987654321") {
      payload = {
        id: 987654321,
        account: { login: "test-org", type: "Organization" },
        permissions: { metadata: "read", contents: "read" },
        suspended_at: null,
      };
    } else if (target === "https://api.github.com/app/installations/987654321/access_tokens") {
      payload = { token: "ghs_synthetic_installation_token", expires_at: new Date(Date.now() + 3600000).toISOString() };
    } else if (target.startsWith("https://api.github.com/installation/repositories?")) {
      payload = { total_count: 0, repositories: [] };
    } else {
      throw new Error("Unexpected mocked GitHub request: " + target);
    }
    return { ok: true, status: 200, json: async () => payload };
  };
  try {
    const result = await service.completeInstallationAuthorization(context, {
      code: "synthetic-one-time-code",
      state: oauthState,
      codeVerifier: authorization.codeVerifier,
    });
    assert.deepEqual(result, { connected: true, account: "test-org", repositoryCount: 0 });
    assert.equal(auditCalls.length, 1);
    assert.equal(auditCalls[0][5], 445566);
    assert.equal(auditCalls[0][6], "verified-installer");
    assert.equal(calls.some((call) => call.target.includes("user/installations")), true);
  } finally {
    global.fetch = originalFetch;
  }
});

test("GitHub installation is rejected when OAuth actor cannot access the supplied installation", async () => {
  const db = {
    withMembership: async (_identityId, _workspaceId, fn) => fn(async () => ({ rows: [], rowCount: 1 })),
  };
  const service = new GithubAppService(db);
  const setupState = new URL((await service.getInstallUrl(context)).url).searchParams.get("state");
  const authorization = await service.beginInstallationAuthorization(context, {
    installationId: "987654321", setupAction: "install", setupState,
  });
  const originalFetch = global.fetch;
  global.fetch = async (url) => {
    const target = String(url);
    const payload = target === "https://github.com/login/oauth/access_token"
      ? { access_token: "ghu_synthetic_user_access_token" }
      : target === "https://api.github.com/user"
        ? { id: 445566, login: "unrelated-user" }
        : { total_count: 1, installations: [{ id: 111111 }] };
    return { ok: true, status: 200, json: async () => payload };
  };
  try {
    await assert.rejects(
      () => service.completeInstallationAuthorization(context, {
        code: "synthetic-one-time-code",
        state: new URL(authorization.url).searchParams.get("state"),
        codeVerifier: authorization.codeVerifier,
      }),
      (error) => error.status === 403,
    );
  } finally {
    global.fetch = originalFetch;
  }
});


test("GitHub repository refresh imports additions and disconnects removals only after complete pagination", async () => {
  const statements = [];
  const db = {
    withMembership: async (_identityId, _workspaceId, fn) => fn(async (sql, params) => {
      statements.push({ sql, params });
      if (sql.includes("list_github_installations_for_workspace")) {
        return { rows: [{
          installation_id: "987654321", account_login: "test-org",
          account_type: "Organization", suspended_at: null,
        }], rowCount: 1 };
      }
      if (sql.includes("INSERT INTO app.repositories")) {
        return { rows: [{ id: "123e4567-e89b-42d3-a456-426614174099" }], rowCount: 1 };
      }
      return { rows: [], rowCount: 1 };
    }),
  };
  const service = new GithubAppService(db);
  const originalFetch = global.fetch;
  global.fetch = async (url) => {
    const target = String(url);
    let payload;
    if (target === "https://api.github.com/app/installations/987654321") {
      payload = {
        id: 987654321,
        account: { login: "test-org", type: "Organization" },
        permissions: { metadata: "read", contents: "read" },
        suspended_at: null,
      };
    } else if (target === "https://api.github.com/app/installations/987654321/access_tokens") {
      payload = { token: "ghs_synthetic_installation_token", expires_at: new Date(Date.now() + 3600000).toISOString() };
    } else if (target.startsWith("https://api.github.com/installation/repositories?")) {
      payload = {
        total_count: 1,
        repositories: [{
          id: 123456789, name: "service", full_name: "test-org/service",
          html_url: "https://github.com/test-org/service", private: true,
          visibility: "private", default_branch: "main", archived: false,
          fork: false, owner: { login: "test-org" }, pushed_at: null,
        }],
      };
    } else {
      throw new Error("Unexpected mocked GitHub request: " + target);
    }
    return { ok: true, status: 200, json: async () => payload };
  };
  try {
    const result = await service.refreshRepositories(context);
    assert.deepEqual(result, { installationCount: 1, repositoryCount: 1, complete: true });
    assert.equal(statements.some((entry) => entry.sql.includes("INSERT INTO app.github_repositories")), true);
    assert.equal(statements.some((entry) => entry.sql.includes("NOT (github_repository_id = ANY")), true);
    assert.equal(statements.some((entry) => entry.sql.includes("github.repositories.refreshed")), true);
  } finally {
    global.fetch = originalFetch;
  }
});

test("GitHub repository refresh skips suspended installations and reports incomplete inventory", async () => {
  let fetchCalled = false;
  const db = {
    withMembership: async (_identityId, _workspaceId, fn) => fn(async (sql) => ({
      rows: sql.includes("list_github_installations_for_workspace") ? [{
        installation_id: "987654321", account_login: "test-org",
        account_type: "Organization", suspended_at: new Date(),
      }] : [],
      rowCount: 1,
    })),
  };
  const service = new GithubAppService(db);
  const originalFetch = global.fetch;
  global.fetch = async () => { fetchCalled = true; throw new Error("should not call GitHub for suspended install"); };
  try {
    const result = await service.refreshRepositories(context);
    assert.deepEqual(result, { installationCount: 1, repositoryCount: 0, complete: false });
    assert.equal(fetchCalled, false);
  } finally {
    global.fetch = originalFetch;
  }
});

test("GitHub repository refresh is restricted to workspace owners and admins", async () => {
  const service = createService();
  await assert.rejects(
    () => service.refreshRepositories({ ...context, role: "member" }),
    (error) => error.status === 403,
  );
});
