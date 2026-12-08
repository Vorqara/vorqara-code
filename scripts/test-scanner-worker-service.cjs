const assert = require("node:assert/strict");
const { test } = require("node:test");
const { ScannerWorkerService } = require("../apps/api/dist/scanner/scanner-worker.service.js");
const { ScannerInternalController } = require("../apps/api/dist/scanner/scanner-internal.controller.js");

const jobId = "30000000-0000-4000-8000-000000000001";
const tenantId = "10000000-0000-4000-8000-000000000001";
const workerId = "scanner-test-0001";

function fixture(overrides = {}) {
  const statements = [];
  const row = {
    id: jobId, tenant_id: tenantId,
    requested_by: "20000000-0000-4000-8000-000000000001",
    worker_id: workerId,
    lease_expires_at: new Date(Date.now() + 60_000),
    status: "running",
    ...overrides,
  };
  const db = {
    claimScanJob: async () => null,
    withTenant: async (_tenant, callback) => callback(async (sql, params) => {
      statements.push({ sql, params });
      if (sql.includes("FROM app.scan_jobs") && sql.includes("FOR UPDATE")) return { rows: [row] };
      if (sql.includes("INSERT INTO app.scans")) return { rows: [{ id: "40000000-0000-4000-8000-000000000001" }] };
      return { rows: [] };
    }),
  };
  const github = { createInstallationAccessToken: async () => "ephemeral-installation-token" };
  return { service: new ScannerWorkerService(db, github), db, github, statements, row };
}

const results = [
  { tool: "semgrep", status: "completed", findings: [{ externalId: "sg-1", title: "Unsafe pattern", severity: "high", filePath: "src/app.ts" }] },
  { tool: "osv-scanner", status: "completed", findings: [] },
  { tool: "gitleaks", status: "completed", findings: [] },
];

test("claim validates worker identity and returns only the leased job token", async () => {
  const { service, db } = fixture();
  db.claimScanJob = async (id, lease) => {
    assert.equal(id, workerId);
    assert.equal(lease, 900);
    return { job_id: jobId, tenant_id: tenantId, repository_id: "repo-1",
      github_repository_id: 123, owner_login: "example", repository_name: "app",
      default_branch: "main", requested_ref: "main", attempts: 1, installation_id: 900001 };
  };
  const result = await service.claim(workerId);
  assert.equal(result.job.id, jobId);
  assert.equal(result.installationToken, "ephemeral-installation-token");
  await assert.rejects(() => service.claim("bad"), (error) => error.status === 400);
});

test("completion stores normalized results and marks the leased job completed", async () => {
  const { service, statements } = fixture();
  const result = await service.complete({ jobId, tenantId, workerId, tools: results });
  assert.deepEqual(result, { accepted: true, tenantId });
  assert.equal(statements.filter((entry) => entry.sql.includes("INSERT INTO app.scans")).length, 3);
  assert.equal(statements.filter((entry) => entry.sql.includes("INSERT INTO app.findings")).length, 1);
  assert.ok(statements.some((entry) => entry.sql.includes("UPDATE app.scan_jobs")));
  assert.ok(statements.some((entry) => entry.sql.includes("INSERT INTO app.audit_log")));
});

test("completion rejects expired or mismatched worker leases", async () => {
  const expired = fixture({ lease_expires_at: new Date(Date.now() - 1000) });
  await assert.rejects(
    () => expired.service.complete({ jobId, tenantId, workerId, tools: results }),
    (error) => error.status === 409,
  );
  const mismatched = fixture({ worker_id: "scanner-other-0001" });
  await assert.rejects(
    () => mismatched.service.complete({ jobId, tenantId, workerId, tools: results }),
    (error) => error.status === 409,
  );
});

test("completion rejects path traversal, duplicate tools and incomplete tool sets", async () => {
  const unsafe = structuredClone(results);
  unsafe[0].findings[0].filePath = "src/../../secrets.txt";
  const { service } = fixture();
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, tools: unsafe }),
    (error) => error.status === 400,
  );
  const windowsAbsolute = structuredClone(results);
  windowsAbsolute[0].findings[0].filePath = "C:\\secrets\\private.txt";
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, tools: windowsAbsolute }),
    (error) => error.status === 400,
  );
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, tools: [results[0], results[0], results[2]] }),
    (error) => error.status === 400,
  );
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, tools: results.slice(0, 2) }),
    (error) => error.status === 400,
  );
});

test("internal scanner routes require the configured bearer credential", async () => {
  process.env.SCANNER_API_TOKEN = "test-scanner-api-token-that-is-long-enough";
  const scanner = { claim: async () => ({ job: null }), complete: async () => ({ accepted: true }) };
  const controller = new ScannerInternalController(scanner);
  assert.throws(
    () => controller.claim({ headers: { authorization: "Bearer wrong" } }, { workerId }),
    (error) => error.status === 401,
  );
  const result = await controller.claim(
    { headers: { authorization: `Bearer ${process.env.SCANNER_API_TOKEN}` } },
    { workerId },
  );
  assert.deepEqual(result, { job: null });
});

test("completion evaluates enabled workspace policy and fails the gate for threshold findings", async () => {
  const fixtureData = fixture();
  fixtureData.db.withTenant = async (_tenant, callback) => callback(async (sql, params) => {
    fixtureData.statements.push({ sql, params });
    if (sql.includes("FROM app.scan_jobs") && sql.includes("FOR UPDATE")) return { rows: [fixtureData.row] };
    if (sql.includes("INSERT INTO app.scans")) return { rows: [{ id: "40000000-0000-4000-8000-000000000001" }] };
    if (sql.includes("FROM app.scan_policies")) return { rows: [{ id: "policy-1", fail_on_severity: "high", fail_on_scanner_error: true }] };
    if (sql.includes("blocking_count")) return { rows: [{ blocking_count: 1 }] };
    return { rows: [] };
  });
  await fixtureData.service.complete({ jobId, tenantId, workerId, tools: results });
  const evaluation = fixtureData.statements.find((entry) => entry.sql.includes("INSERT INTO app.scan_policy_evaluations"));
  assert.ok(evaluation);
  assert.equal(evaluation.params[3], "failed");
  assert.equal(evaluation.params[4], 1);
  const update = fixtureData.statements.find((entry) => entry.sql.includes("UPDATE app.scan_jobs"));
  assert.ok(update);
  assert.equal(update.params[4], "failed");
});

test("only successful scanner results reconcile absent prior open findings", async () => {
  const fixtureData = fixture();
  fixtureData.db.withTenant = async (_tenant, callback) => callback(async (sql, params) => {
    fixtureData.statements.push({ sql, params });
    if (sql.includes("FROM app.scan_jobs") && sql.includes("FOR UPDATE")) return { rows: [fixtureData.row] };
    if (sql.includes("INSERT INTO app.scans")) return { rows: [{ id: "40000000-0000-4000-8000-000000000001" }] };
    if (sql.includes("UPDATE app.findings AS prior")) return { rows: [{ id: "prior-finding" }] };
    return { rows: [] };
  });
  const partialResults = structuredClone(results);
  partialResults[1].status = "failed";
  await fixtureData.service.complete({ jobId, tenantId, workerId, tools: partialResults });
  const reconciliations = fixtureData.statements.filter((entry) => entry.sql.includes("UPDATE app.findings AS prior"));
  assert.equal(reconciliations.length, 2, "failed scanner must not resolve historical findings");
  assert.ok(reconciliations.every((entry) => entry.params[0] === tenantId && entry.params[1] === jobId));
  const audit = fixtureData.statements.filter((entry) => entry.sql.includes("finding.auto_resolved_after_scan"));
  assert.equal(audit.length, 2, "automatic state transitions must be auditable");
});

test("failed scanner results never trigger automatic finding resolution", async () => {
  const fixtureData = fixture();
  fixtureData.db.withTenant = async (_tenant, callback) => callback(async (sql) => {
    fixtureData.statements.push({ sql });
    if (sql.includes("FROM app.scan_jobs") && sql.includes("FOR UPDATE")) return { rows: [fixtureData.row] };
    if (sql.includes("INSERT INTO app.scans")) return { rows: [{ id: "40000000-0000-4000-8000-000000000001" }] };
    return { rows: [] };
  });
  const failedResults = structuredClone(results).map((item) => ({ ...item, status: "failed" }));
  await fixtureData.service.complete({ jobId, tenantId, workerId, tools: failedResults });
  assert.equal(fixtureData.statements.some((entry) => entry.sql.includes("UPDATE app.findings AS prior")), false);
});
