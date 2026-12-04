const assert = require("node:assert/strict");
const { DatabaseService } = require("../apps/api/dist/database/database.service");

const tenantOne = "10000000-0000-4000-8000-000000000001";
const tenantTwo = "10000000-0000-4000-8000-000000000002";
const identityOne = "20000000-0000-4000-8000-000000000001";
const identityTwo = "20000000-0000-4000-8000-000000000002";

async function main() {
  assert.ok(process.env.DATABASE_URL, "DATABASE_URL is required");
  const db = new DatabaseService();

  try {
    await db.onModuleInit();

    // Prove that a failed callback rolls back and the pooled connection can
    // safely be reused for a different tenant without retaining prior context.
    await assert.rejects(
      db.withTenant(tenantOne, async (run) => {
        await run("SET LOCAL ROLE vorqara_app");
        await run(
          "SELECT set_config('app.current_identity_id', $1, true)",
          [identityOne],
        );
        const result = await run(
          "SELECT count(*)::int AS count FROM app.users",
        );
        assert.equal(result.rows[0].count, 1);
        throw new Error("intentional rollback test");
      }),
      /intentional rollback test/,
    );

    await db.withTenant(tenantTwo, async (run) => {
      await run("SET LOCAL ROLE vorqara_app");
      await run(
        "SELECT set_config('app.current_identity_id', $1, true)",
        [identityTwo],
      );
      const users = await run("SELECT count(*)::int AS count FROM app.users");
      const identities = await run(
        "SELECT count(*)::int AS count FROM app.identities",
      );
      assert.equal(users.rows[0].count, 1);
      assert.equal(identities.rows[0].count, 1);
    });

    await assert.rejects(
      db.withTenant("not-a-uuid", async () => undefined),
      /valid tenant UUID/,
    );

    console.log("DatabaseService transaction, rollback, pool reuse and RLS tests passed.");
  } finally {
    await db.onModuleDestroy();
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
