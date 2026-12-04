# Database migrations

Portable PostgreSQL migrations in plain SQL, applied in lexicographic order.
Use a migration runner or apply the numbered files in order. Never run these
against production until the release migration review, backup/restore drill,
and staging validation are complete.

## Migration sequence

1. `0001_core_schema.sql` — original tenant, user, repository, scan, finding and audit schema.
2. `0002_identity_memberships_and_sessions.sql` — global identities, organisation memberships, invitation records and hashed refresh-session storage. Legacy IDs are preserved; existing email addresses are not automatically verified.
3. `0003_tenant_relationships_and_rls_hardening.sql` — tenant-consistent composite relationships, explicit RLS write checks and forced RLS.
4. `0004_personal_workspaces_and_billing.sql` — personal/team/enterprise workspace classification and subscription/usage schema. It deliberately creates no commercial plans, prices, quotas or customer subscriptions.
5. `0005_workspace_owner_invariants.sql` — rejects ownerless workspaces and requires at least one active owner at transaction commit. It preflights existing tenants and fails rather than silently assigning an owner.\n6. `0006_email_auth_challenges.sql` — short-lived, one-time email challenge storage with HMAC digest inputs, attempt limits, issuance rate limits, one-time consumption and function-only access for the runtime role.\n7. `0007_email_sessions_and_personal_provisioning.sql` — verified-email account completion, atomic personal-workspace owner provisioning, opaque refresh-session issuance/resolution/rotation/revocation and refresh-token reuse response.

## Disposable database verification

Run the migration and isolation checks only against a disposable PostgreSQL
database:

```bash
DATABASE_URL="postgresql://..." npm run test:migrations
```

The CI workflow starts PostgreSQL 16, applies every migration, seeds
representative legacy rows, and checks identity migration, cross-tenant
foreign-key rejection, restricted-role RLS visibility, personal workspace
creation, owner retention and the intentionally empty commercial catalogue.
It also runs the database transaction/pool reuse test using a non-owner
application login.

## Tenant isolation model

- Every tenant-owned record carries a tenant ID.
- Cross-tenant relationships are prevented with composite foreign keys.
- Row Level Security is enabled and forced on tenant-owned tables.
- Tenant and identity context is transaction-local.
- The API must resolve the authenticated identity's active membership before
  setting tenant context. A tenant ID from a request is only a selector, never
  proof of access.
- The API runtime role must not own tenant tables and must not have
  `BYPASSRLS`.
- The runtime role is distinct from the migration owner.\n- Authentication challenge records are inaccessible directly to the runtime role; narrowly scoped database functions mediate issue, consume and invalidation operations. The API must generate HMAC-SHA256 digests using a dedicated secret, keep raw codes transient, deliver them through a configured provider, and apply additional IP/device abuse controls.\n- Authentication SECURITY DEFINER routines are owned by `vorqara_auth_executor`, a NOLOGIN BYPASSRLS role with only the table privileges needed for account provisioning and session lifecycle. The migration principal must be permitted to create this role and transfer function ownership. The API connects only as `vorqara_app` and receives EXECUTE on the specific routines, never SET ROLE membership.
- Workspace creation must insert the tenant and its first active owner
  membership in one transaction.
- Audit records are retained according to an explicit policy and are not
  deleted through tenant cascades.

## Rules for new migrations

1. Never modify an applied migration; add a new numbered file.
2. Never drop columns or tables that hold user data without a reviewed,
   reversible migration and backup/restore plan.
3. Any new tenant-owned table must enable and force RLS, define appropriate
   read/write policies, and include cross-tenant relationship constraints in
   the same migration.
4. Include migration tests with representative legacy data and restricted
   runtime-role checks.
5. Do not seed commercial prices, quotas or entitlements until product
   infrastructure and AI costs have been measured near launch.
