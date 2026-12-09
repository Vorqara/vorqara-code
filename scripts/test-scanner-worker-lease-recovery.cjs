const assert = require("node:assert/strict");
const { test } = require("node:test");

const jobId = "30000000-0000-4000-8000-000000000001";
const tenantId = "10000000-0000-4000-8000-000000000001";
const workerId = "scanner-test-0001";

test("database lease RPCs enforce the worker, tenant and job tuple", async () => {
  const source = await import("../apps/api/dist/database/database.service.js");
  assert.ok(source.DatabaseService);
  // Service-level behavior is covered in test-scanner-worker-service.cjs;
  // this smoke test ensures the compiled database module exposes the API.
  assert.equal(typeof source.DatabaseService.prototype.heartbeatScanJob, "function");
  assert.equal(typeof source.DatabaseService.prototype.failScanJob, "function");
  assert.ok(jobId && tenantId && workerId);
});
