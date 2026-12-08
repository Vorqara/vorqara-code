const assert = require("node:assert/strict");
const { test } = require("node:test");
const { ScanQueueService } = require("../apps/api/dist/scans/scan-queue.service.js");

const workspaceId = "10000000-0000-4000-8000-000000000001";
const identityId = "20000000-0000-4000-8000-000000000001";
const originalJobId = "30000000-0000-4000-8000-000000000001";
const githubRepositoryId = "40000000-0000-4000-8000-000000000001";
const scanRepositoryId = "50000000-0000-4000-8000-000000000001";
const context = { workspaceId, identityId, role: "member" };

function fixture(status = "completed") {
  const statements = [];
  const db = {
    withMembership: async (_identity, _workspace, callback) => callback(async (sql, params) => {
      statements.push({ sql, params });
      if (sql.includes("SELECT github_repository_id, requested_ref, status")) {
        return { rows: [{ github_repository_id: githubRepositoryId, requested_ref: "release/1.2", status }] };
      }
      if (sql.includes("FROM app.github_repositories")) {
        return { rows: [{ id: githubRepositoryId, scan_repository_id: scanRepositoryId, default_branch: "main" }] };
      }
      if (sql.includes("COUNT(*)::int AS tenant_pending")) {
        return { rows: [{ tenant_pending: 0, member_pending: 0 }] };
      }
      if (sql.includes("INSERT INTO app.scan_jobs")) {
        return { rows: [{ id: "60000000-0000-4000-8000-000000000001", status: "queued", requested_ref: params[4], created_at: new Date() }] };
      }
      return { rows: [] };
    }),
  };
  return { service: new ScanQueueService(db), statements };
}

test("rescan queues a new job for the same repository and exact requested ref", async () => {
  const { service, statements } = fixture("completed");
  const result = await service.rescan(context, originalJobId);
  assert.equal(result.status, "queued");
  const insert = statements.find((entry) => entry.sql.includes("INSERT INTO app.scan_jobs"));
  assert.ok(insert, "new scan job should be inserted through the standard queue");
  assert.equal(insert.params[1], githubRepositoryId);
  assert.equal(insert.params[2], scanRepositoryId);
  assert.equal(insert.params[4], "release/1.2");
  assert.ok(statements.some((entry) => entry.sql.includes("'scan.requested'")));
});

test("rescan rejects a job that is still queued or running", async () => {
  for (const status of ["queued", "running"]) {
    const { service, statements } = fixture(status);
    await assert.rejects(
      () => service.rescan(context, originalJobId),
      (error) => error.status === 409,
    );
    assert.equal(statements.some((entry) => entry.sql.includes("INSERT INTO app.scan_jobs")), false);
  }
});

test("rescan does not expose jobs from another workspace and validates job IDs", async () => {
  const missingDb = {
    withMembership: async (_identity, _workspace, callback) => callback(async () => ({ rows: [] })),
  };
  const missingService = new ScanQueueService(missingDb);
  await assert.rejects(() => missingService.rescan(context, originalJobId), (error) => error.status === 404);
  const { service } = fixture();
  await assert.rejects(() => service.rescan(context, "not-a-uuid"), (error) => error.status === 400);
});

test("viewer cannot rescan", async () => {
  const { service } = fixture();
  await assert.rejects(
    () => service.rescan({ ...context, role: "viewer" }, originalJobId),
    (error) => error.status === 403,
  );
});
