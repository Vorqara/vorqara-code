const assert = require("node:assert/strict");
const { test } = require("node:test");
const { ScannerWorkerService } = require("../apps/api/dist/scanner/scanner-worker.service.js");
const { ScannerInternalController } = require("../apps/api/dist/scanner/scanner-internal.controller.js");

const jobId = "30000000-0000-4000-8000-000000000001";
const tenantId = "10000000-0000-4000-8000-000000000001";
const workerId = "scanner-test-0001";
const attemptToken = "70000000-0000-4000-8000-000000000001";
const commitSha = "a".repeat(40);

function fixture(overrides = {}) {
  const statements = [];
  const row = {
    id: jobId, tenant_id: tenantId, repository_id: "50000000-0000-4000-8000-000000000001",
    requested_by: "20000000-0000-4000-8000-000000000001",
    worker_id: workerId,
    lease_token: attemptToken,
    lease_expires_at: new Date(Date.now() + 60_000),
    status: "running",
    commit_sha: null,
    ...overrides,
  };
  const db = {
    claimScanJob: async () => null,
    heartbeatScanJob: async () => false,
    failScanJob: async () => false,
    withTenant: async (_tenant, callback) => callback(async (sql, params) => {
      statements.push({ sql, params });
      if (sql.includes("FROM app.scan_jobs") && sql.includes("FOR UPDATE")) return { rows: [row] };
      if (sql.includes("INSERT INTO app.scans")) return { rows: [{ id: "40000000-0000-4000-8000-000000000001" }] };
      return { rows: [] };
    }),
  };
  const github = { createInstallationAccessToken: async () => "ephemeral-installation-token" };
  const gitlab = { workerAccessToken: async () => "ephemeral-gitlab-token" };
  return { service: new ScannerWorkerService(db, github, gitlab), db, github, gitlab, statements, row };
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
    return { job_id: jobId, tenant_id: tenantId, repository_id: "repo-1", provider: "github",
      github_repository_id: "github-repo-id", gitlab_project_id: null, gitlab_connection_id: null,
      clone_url: "https://github.com/example/app.git", owner_login: "example", repository_name: "app",
      default_branch: "main", requested_ref: "main", attempts: 1, attempt_token: attemptToken, installation_id: 900001 };
  };
  const result = await service.claim(workerId);
  assert.equal(result.job.id, jobId);
  assert.equal(result.job.attemptToken, attemptToken);
  assert.equal(result.repositoryToken, "ephemeral-installation-token");
  assert.equal(result.job.provider, "github");
  assert.equal(result.job.cloneUrl, "https://github.com/example/app.git");
  await assert.rejects(() => service.claim("bad"), (error) => error.status === 400);
});


test("provider credential failure is reported against the claimed worker lease", async () => {
  const { service, db, github } = fixture();
  db.claimScanJob = async () => ({
    job_id: jobId, tenant_id: tenantId, repository_id: "repo-3", provider: "github",
    github_repository_id: "github-repo-id", gitlab_project_id: null, gitlab_connection_id: null,
    clone_url: "https://github.com/example/app.git", owner_login: "example",
    repository_name: "app", default_branch: "main", requested_ref: "main",
    attempts: 1, attempt_token: attemptToken, installation_id: 900001,
  });
  github.createInstallationAccessToken = async () => { throw new Error("provider secret must not be returned"); };
  let report;
  db.failScanJob = async (...values) => { report = values; return true; };
  await assert.rejects(
    () => service.claim(workerId),
    (error) => error.status === 400 && !error.message.includes("provider secret"),
  );
  assert.deepEqual(report, [jobId, tenantId, workerId, attemptToken, "provider_auth_failed"]);
});

test("GitLab claims resolve the tenant-scoped OAuth token just in time", async () => {
  const { service, db, gitlab } = fixture();
  let requested = null;
  gitlab.workerAccessToken = async (tenant, connection) => {
    requested = { tenant, connection };
    return "ephemeral-gitlab-token";
  };
  db.claimScanJob = async () => ({
    job_id: jobId, tenant_id: tenantId, repository_id: "repo-2", provider: "gitlab",
    github_repository_id: null, gitlab_project_id: "gitlab-project-id",
    gitlab_connection_id: "gitlab-connection-id",
    clone_url: "https://gitlab.com/group/subgroup/app.git",
    owner_login: "group", repository_name: "app", default_branch: "main",
    requested_ref: "main", attempts: 1, attempt_token: attemptToken, installation_id: null,
  });
  const result = await service.claim(workerId);
  assert.deepEqual(requested, { tenant: tenantId, connection: "gitlab-connection-id" });
  assert.equal(result.job.provider, "gitlab");
  assert.equal(result.job.cloneUrl, "https://gitlab.com/group/subgroup/app.git");
  assert.equal(result.repositoryToken, "ephemeral-gitlab-token");
  assert.equal("installationToken" in result, false);
});


test("heartbeat renews only a valid job, tenant and worker lease", async () => {
  const { service, db } = fixture();
  let args;
  db.heartbeatScanJob = async (...values) => { args = values; return true; };
  assert.deepEqual(await service.heartbeat({ jobId, tenantId, workerId, attemptToken }), { renewed: true });
  assert.deepEqual(args, [jobId, tenantId, workerId, attemptToken, 900]);
  await assert.rejects(
    () => service.heartbeat({ jobId: "invalid", tenantId, workerId, attemptToken }),
    (error) => error.status === 400,
  );
  await assert.rejects(
    () => service.heartbeat({ jobId, tenantId, workerId, attemptToken: "not-a-uuid" }),
    (error) => error.status === 400,
  );
});

test("failure reports accept only safe error codes and delegate the active lease", async () => {
  const { service, db } = fixture();
  let args;
  db.failScanJob = async (...values) => { args = values; return true; };
  assert.deepEqual(await service.fail({ jobId, tenantId, workerId, attemptToken, errorCode: "checkout_failed" }), { reported: true });
  assert.deepEqual(args, [jobId, tenantId, workerId, attemptToken, "checkout_failed"]);
  await assert.rejects(
    () => service.fail({ jobId, tenantId, workerId, attemptToken, errorCode: "raw-secret-in-error" }),
    (error) => error.status === 400,
  );
});

test("completion stores normalized results and marks the leased job completed", async () => {
  const { service, statements } = fixture();
  const result = await service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: results });
  assert.deepEqual(result, { accepted: true, tenantId });
  assert.equal(statements.filter((entry) => entry.sql.includes("INSERT INTO app.scans")).length, 3);
  assert.equal(statements.filter((entry) => entry.sql.includes("INSERT INTO app.findings")).length, 1);
  assert.ok(statements.some((entry) => entry.sql.includes("UPDATE app.scan_jobs") && entry.sql.includes("commit_sha")));
  const completionUpdate = statements.find((entry) => entry.sql.includes("UPDATE app.scan_jobs"));
  assert.equal(completionUpdate.params[5], commitSha);
  assert.ok(statements.some((entry) => entry.sql.includes("INSERT INTO app.audit_log")));
});

test("completion rejects malformed source commit identifiers", async () => {
  const { service } = fixture();
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, attemptToken, commitSha: "main", tools: results }),
    (error) => error.status === 400,
  );
});

test("completion rejects expired or mismatched worker leases", async () => {
  const expired = fixture({ lease_expires_at: new Date(Date.now() - 1000) });
  await assert.rejects(
    () => expired.service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: results }),
    (error) => error.status === 409,
  );
  const mismatched = fixture({ worker_id: "scanner-other-0001" });
  await assert.rejects(
    () => mismatched.service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: results }),
    (error) => error.status === 409,
  );
  const differentSource = fixture({ commit_sha: "b".repeat(40) });
  await assert.rejects(
    () => differentSource.service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: results }),
    (error) => error.status === 409,
  );
  const staleAttempt = fixture({ lease_token: "70000000-0000-4000-8000-000000000002" });
  await assert.rejects(
    () => staleAttempt.service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: results }),
    (error) => error.status === 409,
  );
});

test("completion rejects path traversal, duplicate tools and incomplete tool sets", async () => {
  const unsafe = structuredClone(results);
  unsafe[0].findings[0].filePath = "src/../../secrets.txt";
  const { service } = fixture();
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: unsafe }),
    (error) => error.status === 400,
  );
  const windowsAbsolute = structuredClone(results);
  windowsAbsolute[0].findings[0].filePath = "C:\\secrets\\private.txt";
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: windowsAbsolute }),
    (error) => error.status === 400,
  );
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: [results[0], results[0], results[2]] }),
    (error) => error.status === 400,
  );
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: results.slice(0, 2) }),
    (error) => error.status === 400,
  );
});

test("internal scanner routes require the configured bearer credential", async () => {
  process.env.SCANNER_API_TOKEN = "test-scanner-api-token-that-is-long-enough";
  const scanner = { claim: async () => ({ job: null }), complete: async () => ({ accepted: true }), heartbeat: async () => ({ renewed: true }), fail: async () => ({ reported: true }) };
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
  assert.deepEqual(await controller.heartbeat({ headers: { authorization: `Bearer ${process.env.SCANNER_API_TOKEN}` } }, { jobId, tenantId, workerId, attemptToken }), { renewed: true });
  assert.deepEqual(await controller.fail({ headers: { authorization: `Bearer ${process.env.SCANNER_API_TOKEN}` } }, { jobId, tenantId, workerId, attemptToken, errorCode: "checkout_failed" }), { reported: true });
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
  await fixtureData.service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: results });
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
    if (sql.includes("UPDATE app.canonical_findings AS cf")) return { rows: [{ id: "prior-finding" }] };
    return { rows: [] };
  });
  const partialResults = structuredClone(results);
  partialResults[1].status = "failed";
  await fixtureData.service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: partialResults });
  const reconciliations = fixtureData.statements.filter((entry) => entry.sql.includes("UPDATE app.canonical_findings AS cf"));
  assert.equal(reconciliations.length, 2, "failed scanner must not resolve historical findings");
  assert.ok(reconciliations.every((entry) => entry.params[0] === tenantId && entry.params[1] === fixtureData.row.repository_id && entry.params[3] === jobId));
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
  await fixtureData.service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: failedResults });
  assert.equal(fixtureData.statements.some((entry) => entry.sql.includes("UPDATE app.canonical_findings AS cf")), false);
});

test("completion persists stable canonical identities and links each scan observation", async () => {
  const { service, statements } = fixture();
  await service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: results });
  const canonical = statements.find((entry) => entry.sql.includes("INSERT INTO app.canonical_findings"));
  assert.ok(canonical, "canonical finding must be upserted before observation insert");
  assert.match(canonical.sql, /ON CONFLICT \(tenant_id, repository_id, tool, fingerprint\)/);
  assert.match(canonical.sql, /canonical_finding_id/);
  assert.ok(statements.some((entry) => entry.sql.includes("pg_advisory_xact_lock")));
});

test("completion audits findings reopened by a later scan", async () => {
  const fixtureData = fixture();
  fixtureData.db.withTenant = async (_tenant, callback) => callback(async (sql, params) => {
    fixtureData.statements.push({ sql, params });
    if (sql.includes("FROM app.scan_jobs") && sql.includes("FOR UPDATE")) return { rows: [fixtureData.row] };
    if (sql.includes("INSERT INTO app.scans")) return { rows: [{ id: "40000000-0000-4000-8000-000000000001" }] };
    if (sql.includes("SELECT id, external_key FROM app.canonical_findings")) return { rows: [{ id: "canonical-1", external_key: "sg-1" }] };
    return { rows: [] };
  });
  await fixtureData.service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: results });
  const reopened = fixtureData.statements.find((entry) => entry.sql.includes("finding.reopened_after_rescan"));
  assert.ok(reopened, "reopening a resolved finding must be audited");
  assert.deepEqual(JSON.parse(reopened.params[4]), ["canonical-1"]);
});

test("completion rejects duplicate finding identifiers within one scanner result", async () => {
  const duplicateResults = structuredClone(results);
  duplicateResults[0].findings.push({ ...duplicateResults[0].findings[0] });
  const { service } = fixture();
  await assert.rejects(
    () => service.complete({ jobId, tenantId, workerId, attemptToken, commitSha, tools: duplicateResults }),
    (error) => error.status === 400,
  );
});
