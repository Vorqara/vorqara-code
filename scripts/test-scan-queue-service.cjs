const assert = require("node:assert/strict");
const { test } = require("node:test");
const { ScanQueueService } = require("../apps/api/dist/scans/scan-queue.service.js");

const identityId = "20000000-0000-4000-8000-000000000001";
const workspaceId = "10000000-0000-4000-8000-000000000001";
const githubId = "30000000-0000-4000-8000-000000000001";
const gitlabId = "40000000-0000-4000-8000-000000000001";
const context = { identityId, workspaceId, role: "owner" };

function fixture(rescanStatus = "completed") {
  const statements = [];
  const db = { withMembership: async (_identity, _workspace, callback) => callback(async (sql, params) => {
    statements.push({ sql, params });
    if (sql.includes("FROM app.scan_jobs") && sql.includes("SELECT provider")) return { rows: rescanStatus ? [{
      provider: "github", github_repository_id: githubId, gitlab_project_id: null,
      requested_ref: "release/1.2", status: rescanStatus,
    }] : [] };
    if (sql.includes("FROM app.gitlab_projects gp")) return { rows: [{
      id: gitlabId, name: "service", http_url_to_repo: "https://gitlab.com/group/service.git", default_branch: "main",
    }] };
    if (sql.includes("FROM app.github_repositories")) return { rows: [{
      id: githubId, scan_repository_id: "50000000-0000-4000-8000-000000000001", default_branch: "main",
    }] };
    if (sql.includes("INSERT INTO app.repositories")) return { rows: [{ id: "50000000-0000-4000-8000-000000000002" }] };
    if (sql.includes("COUNT(*)::int AS tenant_pending")) return { rows: [{ tenant_pending: 0, member_pending: 0 }] };
    if (sql.includes("INSERT INTO app.scan_jobs")) return { rows: [{
      id: "60000000-0000-4000-8000-000000000001", status: "queued", requested_ref: "main", created_at: new Date(),
    }] };
    return { rows: [], rowCount: 1 };
  })};
  return { service: new ScanQueueService(db), statements };
}

test("GitLab project scan requests join the shared repository identity and queue", async () => {
  const { service, statements } = fixture();
  const result = await service.create(context, { gitlabProjectId: gitlabId });
  assert.equal(result.provider, "gitlab");
  assert.equal(result.status, "queued");
  const repository = statements.find(x => x.sql.includes("INSERT INTO app.repositories"));
  assert.deepEqual(repository.params, [workspaceId, "service", "https://gitlab.com/group/service.git"]);
  const job = statements.find(x => x.sql.includes("INSERT INTO app.scan_jobs"));
  assert.deepEqual(job.params, [workspaceId, "gitlab", null, gitlabId, "50000000-0000-4000-8000-000000000002", identityId, "main"]);
  assert.ok(statements.some(x => x.sql.includes("'scan.requested'")));
});

test("GitHub scan admission remains compatible with the provider-neutral queue", async () => {
  const { service, statements } = fixture();
  const result = await service.create(context, { githubRepositoryId: githubId, requestedRef: "release/1" });
  assert.equal(result.provider, "github");
  const job = statements.find(x => x.sql.includes("INSERT INTO app.scan_jobs"));
  assert.deepEqual(job.params, [workspaceId, "github", githubId, null, "50000000-0000-4000-8000-000000000001", identityId, "release/1"]);
});

test("scan admission rejects missing, mixed, malformed and viewer requests", async () => {
  const { service } = fixture();
  await assert.rejects(() => service.create(context, {}), e => e.status === 400);
  await assert.rejects(() => service.create(context, { githubRepositoryId: githubId, gitlabProjectId: gitlabId }), e => e.status === 400);
  await assert.rejects(() => service.create(context, { gitlabProjectId: "bad" }), e => e.status === 400);
  await assert.rejects(() => service.create({ ...context, role: "viewer" }, { gitlabProjectId: gitlabId }), e => e.status === 403);
});


test("rescan queues the same provider, repository and exact ref through normal admission", async () => {
  const { service, statements } = fixture();
  const result = await service.rescan(context, "70000000-0000-4000-8000-000000000001");
  assert.equal(result.status, "queued");
  assert.equal(result.provider, "github");
  const insert = statements.find(x => x.sql.includes("INSERT INTO app.scan_jobs"));
  assert.deepEqual(insert.params, [
    workspaceId, "github", githubId, null,
    "50000000-0000-4000-8000-000000000001", identityId, "release/1.2",
  ]);
});

test("rescan rejects queued and running jobs without inserting another job", async () => {
  for (const status of ["queued", "running"]) {
    const { service, statements } = fixture(status);
    await assert.rejects(() => service.rescan(context, "70000000-0000-4000-8000-000000000001"), e => e.status === 409);
    assert.equal(statements.some(x => x.sql.includes("INSERT INTO app.scan_jobs")), false);
  }
});

test("rescan enforces workspace scoping and validates job IDs", async () => {
  const { service } = fixture(null);
  await assert.rejects(() => service.rescan(context, "70000000-0000-4000-8000-000000000001"), e => e.status === 404);
  await assert.rejects(() => service.rescan(context, "not-a-uuid"), e => e.status === 400);
});

test("viewer cannot rescan", async () => {
  const { service } = fixture();
  await assert.rejects(
    () => service.rescan({ ...context, role: "viewer" }, "70000000-0000-4000-8000-000000000001"),
    e => e.status === 403,
  );
});
