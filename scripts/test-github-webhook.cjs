const assert = require("node:assert/strict");
const { test } = require("node:test");
const { createHmac } = require("node:crypto");
const { GithubWebhookController } = require("../apps/api/dist/integrations/github-webhook.controller.js");

process.env.GITHUB_WEBHOOK_SECRET = "test-webhook-secret-with-at-least-32-bytes";

function request(payload) {
  const rawBody = Buffer.from(JSON.stringify(payload));
  return { rawBody, body: payload };
}
function signature(rawBody) {
  return "sha256=" + createHmac("sha256", process.env.GITHUB_WEBHOOK_SECRET).update(rawBody).digest("hex");
}

test("signed installation webhook passes verified delivery metadata to the tenant service", async () => {
  const calls = [];
  const controller = new GithubWebhookController({ handleWebhook: async (input) => { calls.push(input); return { accepted: true, matched: true }; } });
  const payload = {
    action: "suspend",
    installation: { id: 123456, account: { login: "example-org", type: "Organization" }, permissions: { metadata: "read", contents: "read" }, suspended_at: "2026-12-07T00:00:00Z" },
    sender: { login: "installer" },
  };
  const req = request(payload);
  const result = await controller.receive(req, signature(req.rawBody), "delivery-123", "installation");
  assert.deepEqual(result, { accepted: true, matched: true });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].installationId, "123456");
  assert.equal(calls[0].action, "suspend");
  assert.equal(calls[0].senderLogin, "installer");
  assert.match(calls[0].payloadSha256, /^[a-f0-9]{64}$/);
});

test("invalid webhook signatures are rejected before service invocation", async () => {
  const controller = new GithubWebhookController({ handleWebhook: async () => { throw new Error("must not run"); } });
  const req = request({ action: "deleted", installation: { id: 123456 } });
  await assert.rejects(
    () => controller.receive(req, "sha256=" + "0".repeat(64), "delivery-124", "installation"),
    (error) => error.status === 401,
  );
});

test("unsupported signed webhook events are acknowledged without processing", async () => {
  const controller = new GithubWebhookController({ handleWebhook: async () => { throw new Error("must not run"); } });
  const req = request({ action: "opened" });
  const result = await controller.receive(req, signature(req.rawBody), "delivery-125", "issues");
  assert.deepEqual(result, { accepted: true, matched: false, ignored: true });
});

test("webhook requests without captured raw bytes fail closed", async () => {
  const controller = new GithubWebhookController({ handleWebhook: async () => { throw new Error("must not run"); } });
  await assert.rejects(
    () => controller.receive({ body: {} }, "sha256=" + "0".repeat(64), "delivery-126", "installation"),
    (error) => error.status === 401,
  );
});
