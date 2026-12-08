const assert = require("node:assert/strict");
const { test } = require("node:test");
const { createHmac } = require("node:crypto");

process.env.AUTH_CHALLENGE_SECRET = "test-secret-that-is-not-used-outside-ci-123456";
process.env.API_ALLOWED_ORIGINS = "http://localhost:3000";
process.env.NODE_ENV = "test";

const { AuthService } = require("../apps/api/dist/auth/auth.service.js");
const { AuthController } = require("../apps/api/dist/auth/auth.controller.js");
const { ResendAuthEmailSender } = require("../apps/api/dist/auth/resend-auth-email.sender.js");

function createHarness(senderOverride) {
  const calls = {};
  const db = {
    issueAuthChallenge: async (...args) => { calls.issue = args; return "123e4567-e89b-42d3-a456-426614174000"; },
    invalidateAuthChallenge: async (...args) => { calls.invalidate = args; },
    completeEmailAuth: async (...args) => {
      calls.complete = args;
      return { identityId: "123e4567-e89b-42d3-a456-426614174001", sessionId: "123e4567-e89b-42d3-a456-426614174002", createdIdentity: true };
    },
    rotateAuthSession: async (...args) => { calls.rotate = args; return "123e4567-e89b-42d3-a456-426614174003"; },
    resolveAuthSession: async (...args) => {
      calls.resolve = args;
      return { identityId: "123e4567-e89b-42d3-a456-426614174001", sessionId: "123e4567-e89b-42d3-a456-426614174002", expiresAt: new Date("2030-01-01T00:00:00.000Z") };
    },
    listIdentityWorkspaces: async (...args) => {
      calls.listWorkspaces = args;
      return [{ workspaceId: "123e4567-e89b-42d3-a456-426614174004", workspaceName: "Personal workspace", accountType: "personal", role: "owner" }];
    },
    setAuthSessionWorkspace: async (...args) => { calls.selectWorkspace = args; return true; },
    getAuthSessionWorkspace: async (...args) => {
      calls.getActiveWorkspace = args;
      return { workspaceId: "123e4567-e89b-42d3-a456-426614174004", workspaceName: "Personal workspace", accountType: "personal", role: "owner" };
    },
    revokeAuthSession: async (...args) => { calls.revoke = args; },
  };
  const sent = [];
  const sender = senderOverride ?? { sendVerificationCode: async (message) => { sent.push(message); } };
  return { service: new AuthService(db, sender), db, calls, sent };
}

test("email challenge is eight digits, short-lived, HMAC-digested and not returned", async () => {
  const h = createHarness();
  const challengeId = await h.service.requestCode("  Developer@Example.com ");
  assert.equal(challengeId, "123e4567-e89b-42d3-a456-426614174000");
  assert.equal(h.sent.length, 1);
  assert.equal(h.sent[0].to, "developer@example.com");
  assert.match(h.sent[0].code, /^\d{8}$/);
  assert.equal(h.calls.issue[0], "developer@example.com");
  assert.equal(h.calls.issue[1], "login");
  assert.equal(h.calls.issue[2].length, 32);
  assert.equal(h.calls.issue[3], null);
  assert.ok(h.calls.issue[4] instanceof Date);
});

test("verified email creates a session using only a token digest in storage", async () => {
  const h = createHarness();
  const code = "00420819";
  const result = await h.service.verifyCode({ challengeId: "123e4567-e89b-42d3-a456-426614174000", email: "developer@example.com", code });
  const expected = createHmac("sha256", process.env.AUTH_CHALLENGE_SECRET)
    .update("vorqara-code:email-login:v1\0").update("developer@example.com").update("\0").update(code).digest();
  assert.deepEqual(h.calls.complete[2], expected);
  assert.equal(h.calls.complete[3].length, 32);
  assert.notEqual(h.calls.complete[3].toString("base64url"), result.refreshToken);
  assert.match(result.refreshToken, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(result.identityId, "123e4567-e89b-42d3-a456-426614174001");
});

test("refresh rotates opaque tokens and logout revokes their digest", async () => {
  const h = createHarness();
  const next = await h.service.refresh("A".repeat(43));
  assert.match(next, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(h.calls.rotate[0].length, 32);
  assert.equal(h.calls.rotate[1].length, 32);
  const session = await h.service.getSession(next);
  assert.equal(session.identityId, "123e4567-e89b-42d3-a456-426614174001");
  await h.service.logout(next);
  assert.equal(h.calls.revoke[0].length, 32);
});

test("failed email delivery invalidates the challenge", async () => {
  const h = createHarness({ sendVerificationCode: async () => { throw new Error("provider unavailable"); } });
  await assert.rejects(() => h.service.requestCode("developer@example.com"));
  assert.equal(h.calls.invalidate[0], "123e4567-e89b-42d3-a456-426614174000");
  assert.equal(h.calls.invalidate[1], "developer@example.com");
});

test("verification controller sets a host-only HttpOnly SameSite cookie scoped to the API", async () => {
  const controller = new AuthController({ verifyCode: async () => ({ identityId: "123e4567-e89b-42d3-a456-426614174001", refreshToken: "A".repeat(43) }) });
  const cookies = [];
  const response = { cookie: (...args) => cookies.push(args) };
  const result = await controller.verifyCode(
    { challengeId: "123e4567-e89b-42d3-a456-426614174000", email: "developer@example.com", code: "00420819" },
    { headers: { origin: "http://localhost:3000" } }, response,
  );
  assert.equal(result.authenticated, true);
  assert.equal(cookies[0][0], "vorqara_code_session");
  assert.equal(cookies[0][2].httpOnly, true);
  assert.equal(cookies[0][2].sameSite, "lax");
  assert.equal(cookies[0][2].secure, false);
  assert.equal(cookies[0][2].path, "/api");
});

test("verification rejects an untrusted origin", async () => {
  const controller = new AuthController({ verifyCode: async () => { throw new Error("must not run"); } });
  await assert.rejects(() => controller.verifyCode(
    { challengeId: "123e4567-e89b-42d3-a456-426614174000", email: "a@b.com", code: "12345678" },
    { headers: { origin: "https://attacker.example" } }, { cookie: () => {} },
  ), (error) => error.status === 401);
});

test("workspace selection is bound to the session digest and rejects unverified membership", async () => {
  const h = createHarness();
  await h.service.selectWorkspace("A".repeat(43), "123e4567-e89b-42d3-a456-426614174004");
  assert.equal(h.calls.selectWorkspace[0].length, 32);
  assert.equal(h.calls.selectWorkspace[1], "123e4567-e89b-42d3-a456-426614174004");
  assert.equal((await h.service.getActiveWorkspace("A".repeat(43))).workspaceId, "123e4567-e89b-42d3-a456-426614174004");
  h.db.setAuthSessionWorkspace = async () => false;
  await assert.rejects(() => h.service.selectWorkspace("A".repeat(43), "123e4567-e89b-42d3-a456-426614174099"), (error) => error.status === 403);
});

test("email issuance maps database rate limits to HTTP 429", async () => {
  const h = createHarness();
  h.db.issueAuthChallenge = async () => { const error = new Error("rate limited"); error.code = "P0001"; throw error; };
  await assert.rejects(() => h.service.requestCode("developer@example.com"), (error) => error.status === 429);
});

test("invalid or expired challenges map to HTTP 401", async () => {
  const h = createHarness();
  h.db.completeEmailAuth = async () => { const error = new Error("invalid challenge"); error.code = "28000"; throw error; };
  await assert.rejects(() => h.service.verifyCode({ challengeId: "123e4567-e89b-42d3-a456-426614174000", email: "developer@example.com", code: "00420819" }), (error) => error.status === 401);
});

test("Resend sender posts transactional OTP without exposing provider data", async () => {
  const previousKey = process.env.RESEND_API_KEY, previousFrom = process.env.RESEND_FROM_EMAIL, previousFetch = global.fetch;
  let request;
  process.env.RESEND_API_KEY = "re_test_key";
  process.env.RESEND_FROM_EMAIL = "Vorqara Code <auth@notify.code.vorqara.com>";
  global.fetch = async (url, options) => { request = { url, options }; return { ok: true, status: 200 }; };
  try {
    await new ResendAuthEmailSender().sendVerificationCode({ to: "developer@example.com", code: "00420819", expiresInMinutes: 10 });
    assert.equal(request.url, "https://api.resend.com/emails");
    assert.equal(request.options.method, "POST");
    assert.equal(request.options.headers.Authorization, "Bearer re_test_key");
    const body = JSON.parse(request.options.body);
    assert.deepEqual(body.to, ["developer@example.com"]);
    assert.equal(body.from, "Vorqara Code <auth@notify.code.vorqara.com>");
    assert.match(body.text, /00420819/);
    assert.match(body.html, /00420819/);
    assert.match(body.text, /10 minutes/);
  } finally {
    global.fetch = previousFetch;
    if (previousKey === undefined) delete process.env.RESEND_API_KEY; else process.env.RESEND_API_KEY = previousKey;
    if (previousFrom === undefined) delete process.env.RESEND_FROM_EMAIL; else process.env.RESEND_FROM_EMAIL = previousFrom;
  }
});

test("Resend sender fails closed without credentials and hides provider errors", async () => {
  const previousKey = process.env.RESEND_API_KEY, previousFrom = process.env.RESEND_FROM_EMAIL, previousFetch = global.fetch;
  delete process.env.RESEND_API_KEY;
  process.env.RESEND_FROM_EMAIL = "Vorqara Code <auth@notify.code.vorqara.com>";
  let fetchCalled = false;
  global.fetch = async () => { fetchCalled = true; return { ok: false, status: 401, text: async () => "sensitive provider response" }; };
  try {
    await assert.rejects(() => new ResendAuthEmailSender().sendVerificationCode({ to: "developer@example.com", code: "00420819", expiresInMinutes: 10 }), (error) => error.status === 503);
    assert.equal(fetchCalled, false);
    process.env.RESEND_API_KEY = "re_test_key";
    await assert.rejects(() => new ResendAuthEmailSender().sendVerificationCode({ to: "developer@example.com", code: "00420819", expiresInMinutes: 10 }), (error) => error.status === 503 && !String(error.message).includes("sensitive"));
  } finally {
    global.fetch = previousFetch;
    if (previousKey === undefined) delete process.env.RESEND_API_KEY; else process.env.RESEND_API_KEY = previousKey;
    if (previousFrom === undefined) delete process.env.RESEND_FROM_EMAIL; else process.env.RESEND_FROM_EMAIL = previousFrom;
  }
});


test("workspace guard derives request context from the HttpOnly session and active workspace", async () => {
  const { WorkspaceAuthGuard } = require("../apps/api/dist/auth/workspace-auth.guard.js");
  const guard = new WorkspaceAuthGuard({
    getSession: async (token) => {
      assert.equal(token, "A".repeat(43));
      return { identityId: "123e4567-e89b-42d3-a456-426614174001", expiresAt: new Date("2030-01-01T00:00:00.000Z") };
    },
    getActiveWorkspace: async (token) => {
      assert.equal(token, "A".repeat(43));
      return { workspaceId: "123e4567-e89b-42d3-a456-426614174004", workspaceName: "Personal workspace", accountType: "personal", role: "owner" };
    },
  });
  const request = { headers: { cookie: "other=x; vorqara_code_session=" + "A".repeat(43) } };
  const allowed = await guard.canActivate({ switchToHttp: () => ({ getRequest: () => request }) });
  assert.equal(allowed, true);
  assert.equal(request.workspaceAuth.identityId, "123e4567-e89b-42d3-a456-426614174001");
  assert.equal(request.workspaceAuth.workspaceId, "123e4567-e89b-42d3-a456-426614174004");
  assert.equal(request.workspaceAuth.role, "owner");
});

test("workspace guard denies missing sessions and sessions without an active workspace", async () => {
  const { WorkspaceAuthGuard } = require("../apps/api/dist/auth/workspace-auth.guard.js");
  const context = (request) => ({ switchToHttp: () => ({ getRequest: () => request }) });
  const noCookie = new WorkspaceAuthGuard({});
  await assert.rejects(() => noCookie.canActivate(context({ headers: {} })), (error) => error.status === 401);
  const noWorkspace = new WorkspaceAuthGuard({
    getSession: async () => ({ identityId: "123e4567-e89b-42d3-a456-426614174001", expiresAt: new Date() }),
    getActiveWorkspace: async () => null,
  });
  await assert.rejects(() => noWorkspace.canActivate(context({ headers: { cookie: "vorqara_code_session=" + "A".repeat(43) } })), (error) => error.status === 403);
});
