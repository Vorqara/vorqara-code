const assert = require("node:assert/strict");
const { test } = require("node:test");
const {
  AiSecurityIntelligenceService,
  redactSecrets,
  validateIntelligence,
} = require("../apps/api/dist/ai/ai-security-intelligence.service.js");

const valid = {
  summary: "A potentially unsafe input flow was detected.",
  evidence: ["Semgrep reported rule X in src/handler.ts."],
  attack_scenario: "An attacker may reach the input if the route is exposed.",
  business_impact: "Untrusted input may affect application integrity.",
  remediation: ["Validate and constrain input at the trust boundary."],
  confidence: "medium",
  assumptions: ["Route exposure has not been independently verified."],
};

test("AI context redaction masks common credentials and private keys", () => {
  const redacted = redactSecrets("ghp_abcdefghijklmnopqrstuvwxyz123456 password=hunter2\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----");
  assert.doesNotMatch(redacted, /ghp_abcdefghijklmnopqrstuvwxyz123456|hunter2|BEGIN PRIVATE KEY-----\nabc/);
  assert.match(redacted, /REDACTED/);
});

test("AI response validation accepts the contract and rejects unsupported confidence", () => {
  assert.deepEqual(validateIntelligence(valid), valid);
  assert.throws(() => validateIntelligence({ ...valid, confidence: "certain" }));
  assert.throws(() => validateIntelligence({ ...valid, evidence: "not-an-array" }));
});

test("AI analysis uses only workspace finding evidence, redacts context, persists and audits advisory output", async () => {
  const statements = [];
  const finding = {
    id: "30000000-0000-4000-8000-000000000001",
    title: "Unsafe input",
    description: "Scanner evidence",
    severity: "high",
    state: "open",
    tool: "semgrep",
    file_path: "src/handler.ts",
    scan_id: "40000000-0000-4000-8000-000000000001",
    scan_status: "completed",
    repository_name: "demo",
  };
  const db = {
    withMembership: async (identity, tenant, callback) => {
      assert.equal(identity, "20000000-0000-4000-8000-000000000001");
      assert.equal(tenant, "10000000-0000-4000-8000-000000000001");
      return callback(async (sql, params) => {
        statements.push({ sql, params });
        if (sql.includes("FROM app.findings")) return { rows: [finding] };
        if (sql.includes("ai_security_analysis_rate_limits")) return { rows: [{ request_count: 1 }] };
        if (sql.includes("INSERT INTO app.ai_security_analyses")) return { rows: [{ id: "50000000-0000-4000-8000-000000000001", created_at: new Date() }] };
        return { rows: [] };
      }, "member");
    },
  };
  const previousFetch = global.fetch;
  const previousEnv = { key: process.env.AI_API_KEY, model: process.env.AI_MODEL, base: process.env.AI_API_BASE_URL };
  let providerRequest;
  process.env.AI_API_KEY = "unit-test-provider-secret";
  process.env.AI_MODEL = "test-model";
  process.env.AI_API_BASE_URL = "https://ai.example/v1";
  global.fetch = async (_url, options) => {
    providerRequest = { headers: options.headers, body: JSON.parse(options.body) };
    return new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify(valid) } }] }), {
      status: 200, headers: { "content-type": "application/json" },
    });
  };
  try {
    const service = new AiSecurityIntelligenceService(db);
    const result = await service.analyze({
      identityId: "20000000-0000-4000-8000-000000000001",
      workspaceId: "10000000-0000-4000-8000-000000000001",
      workspaceName: "Test",
      accountType: "team",
      role: "member",
      sessionExpiresAt: new Date(Date.now() + 60_000),
    }, finding.id, { sourceContext: "password=super-secret-value" });
    assert.equal(result.advisory, true);
    assert.equal(result.result.summary, valid.summary);
    assert.match(JSON.stringify(providerRequest.body), /REDACTED/);
    assert.doesNotMatch(JSON.stringify(providerRequest.body), /super-secret-value|unit-test-provider-secret/);
    assert.ok(statements.some((entry) => entry.sql.includes("INSERT INTO app.ai_security_analyses")));
    assert.ok(statements.some((entry) => entry.sql.includes("ai.finding.analysis.created")));
  } finally {
    global.fetch = previousFetch;
    if (previousEnv.key === undefined) delete process.env.AI_API_KEY; else process.env.AI_API_KEY = previousEnv.key;
    if (previousEnv.model === undefined) delete process.env.AI_MODEL; else process.env.AI_MODEL = previousEnv.model;
    if (previousEnv.base === undefined) delete process.env.AI_API_BASE_URL; else process.env.AI_API_BASE_URL = previousEnv.base;
  }
});

test("AI analysis enforces a five-request per-minute limit before contacting provider", async () => {
  const db = {
    withMembership: async (_identity, _tenant, callback) => callback(async (sql) => {
      if (sql.includes("FROM app.findings")) return { rows: [{
        id: "30000000-0000-4000-8000-000000000001", scan_id: "40000000-0000-4000-8000-000000000001",
      }] };
      if (sql.includes("ai_security_analysis_rate_limits")) return { rows: [] };
      return { rows: [] };
    }, "member"),
  };
  const previousEnv = { key: process.env.AI_API_KEY, model: process.env.AI_MODEL, base: process.env.AI_API_BASE_URL };
  process.env.AI_API_KEY = "unit-test-provider-secret";
  process.env.AI_MODEL = "test-model";
  process.env.AI_API_BASE_URL = "https://ai.example/v1";
  try {
    const service = new AiSecurityIntelligenceService(db);
    await assert.rejects(() => service.analyze({
      identityId: "20000000-0000-4000-8000-000000000001",
      workspaceId: "10000000-0000-4000-8000-000000000001",
      workspaceName: "Test", accountType: "team", role: "member", sessionExpiresAt: new Date(),
    }, "30000000-0000-4000-8000-000000000001", {}), (error) => error.getStatus?.() === 429);
  } finally {
    if (previousEnv.key === undefined) delete process.env.AI_API_KEY; else process.env.AI_API_KEY = previousEnv.key;
    if (previousEnv.model === undefined) delete process.env.AI_MODEL; else process.env.AI_MODEL = previousEnv.model;
    if (previousEnv.base === undefined) delete process.env.AI_API_BASE_URL; else process.env.AI_API_BASE_URL = previousEnv.base;
  }
});
