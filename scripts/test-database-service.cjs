const assert = require("node:assert/strict");

assert.ok(
  process.env.APP_DATABASE_URL,
  "APP_DATABASE_URL must use the restricted non-owner test role",
);
process.env.DATABASE_URL = process.env.APP_DATABASE_URL;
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

    // A failed tenant transaction must roll back cleanly before pool reuse.
    await assert.rejects(
      db.withTenant(tenantOne, async (run) => {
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

    await db.withMembership(identityTwo, tenantTwo, async (run, role) => {
      assert.equal(role, "member");
      const users = await run("SELECT count(*)::int AS count FROM app.users");
      const identities = await run(
        "SELECT count(*)::int AS count FROM app.identities",
      );
      const memberships = await run(
        "SELECT count(*)::int AS count FROM app.tenant_memberships",
      );
      assert.equal(users.rows[0].count, 1);
      assert.equal(identities.rows[0].count, 1);
      assert.equal(memberships.rows[0].count, 1);
    });

    await assert.rejects(
      db.withMembership(identityOne, tenantTwo, async () => undefined),
      /Active organisation membership required/,
    );

    await assert.rejects(
      db.withMembership("not-a-uuid", tenantOne, async () => undefined),
      /Valid identity and tenant UUIDs/,
    );

    console.log(
      "DatabaseService membership resolution, RLS, rollback and pool reuse tests passed.",
    );
  } finally {
    await db.onModuleDestroy();
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
