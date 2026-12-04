# Vorqara Code — Initial Database and Tenant-Isolation Review

Review date: 2026-12-04
Reviewed files: `migrations/0001_core_schema.sql`, `apps/api/src/database/database.service.ts`, `migrations/README.md`
Status: Findings and recommendations only. No schema or production database changes made.

## Executive assessment

The initial migration enables PostgreSQL Row Level Security (RLS), which is a useful starting point. It is not yet safe to treat the schema as production-ready multi-tenant isolation. The API currently has no authenticated request pipeline, and the tenant helper accepts a tenant ID as a method argument without proving the caller is authorised for it.

Do not connect real customer repositories or store production customer source code until the findings below are resolved and tested.

## Findings

### DB-01 — Tenant context is not yet bound to authenticated identity
Severity: Critical architectural blocker

`DatabaseService.withTenant(tenantId, fn)` sets the supplied tenant ID as a transaction-local setting. No inspected authentication/session or membership layer establishes that the caller is entitled to that tenant. If a future controller passes a caller-controlled tenant ID, RLS will faithfully scope queries to the wrong tenant.

Required:
- Authenticate user/service identity before tenant-scoped operations.
- Resolve tenant membership and role from trusted server-side data.
- Derive tenant context server-side; never accept a raw tenant ID as proof of authority.
- Restrict direct access to the helper to trusted application services.
- Test that changing request body/header tenant identifiers cannot change the effective tenant.

### DB-02 — INSERT policies are missing for tenants and users
Severity: High

The policies `tenants_isolation` and `users_tenant_isolation` define `USING` but no explicit `WITH CHECK`. They do not provide the intended insert-time tenant validation. Under the current application grants, tenant/user creation workflows cannot safely be implemented as assumed.

Required:
- Define narrowly scoped creation/bootstrap flows.
- Add explicit `WITH CHECK` policies for allowed writes.
- Avoid allowing an ordinary tenant member to create a tenant or grant themselves privileged membership.
- Prefer a controlled bootstrap function/service with a dedicated least-privilege role where justified.
- Test INSERT, UPDATE and DELETE semantics for each table and role.

### DB-03 — Foreign keys do not enforce tenant-consistent relationships
Severity: High

The schema uses single-column foreign keys from scans to repositories, findings to scans and audit records to users. PostgreSQL referential-integrity checks do not themselves enforce RLS visibility. A row with the current tenant ID could potentially reference a related row belonging to another tenant if its identifier is known or supplied.

Required:
- Add tenant-scoped unique keys on parent rows, such as `(tenant_id, id)`.
- Replace or supplement relationships with composite foreign keys that include `tenant_id`.
- Apply this consistently to scans/repositories, findings/scans and audit actor/user relationships where the data model requires same-tenant ownership.
- Add negative tests attempting cross-tenant references.

### DB-04 — Runtime role deployment and RLS bypass characteristics are unverified
Severity: High

The migration creates `vorqara_app NOLOGIN` and grants it table privileges, but the repository does not show how a real login role is provisioned or made a member of this role. It also does not establish whether the actual connection role owns protected tables, has `BYPASSRLS`, or can assume a privileged role.

Required:
- Separate migration/owner role from runtime role.
- Ensure the runtime connection role is not table owner and has no `BYPASSRLS`.
- Review role membership, SET ROLE privileges, schema grants and default privileges.
- Consider `FORCE ROW LEVEL SECURITY` where appropriate, while retaining a controlled migration path.
- Verify actual role attributes in CI/integration environment.

### DB-05 — User identity and tenant membership are coupled
Severity: Medium / architecture decision

The `users` table has one `tenant_id` and a globally unique email. This means one user identity cannot naturally belong to multiple organisations. That may be acceptable for a deliberately single-tenant-per-user first release, but it is restrictive for an organisation SaaS model.

Recommendation:
- Decide whether a person can belong to multiple customer organisations.
- If yes, separate global user identity from tenant membership and store role on the membership.
- Define invite acceptance, account recovery, membership revocation and organisation switching before building authentication UI.
- Do not change the schema until this product decision is confirmed.

### DB-06 — Tenant deletion cascades into audit history
Severity: Medium

Tenant foreign keys use `ON DELETE CASCADE`, including the audit log. A tenant deletion could remove the corresponding audit history.

Recommendation:
- Define legal, contractual and operational audit retention requirements.
- Prefer an explicit tenant offboarding and retention workflow over casual hard deletion.
- Consider immutable archival or controlled tombstoning before data purge, subject to privacy and retention requirements.

### DB-07 — Tenant transaction helper needs stronger failure handling and tests
Severity: Medium

The helper correctly uses transaction-local `set_config(..., true)`, which is preferable to session-scoped tenant state. However, rollback failure handling and connection-pool reset behaviour are not tested. The helper's callback type also erases the query result type.

Required:
- Add tests for normal completion, callback failure, rollback, connection release and reuse.
- Ensure a failed rollback cannot silently return a contaminated connection to the pool; destroy the connection if its transaction state is uncertain.
- Validate tenant ID format before beginning the transaction.
- Keep tenant context transaction-local.
- Preserve generic query result typing.

## Required acceptance tests before production

1. Two tenants cannot read each other's tenants, users, repositories, scans, findings or audit rows.
2. Tenant A cannot insert/update/delete a row with Tenant B's tenant ID.
3. Tenant A cannot create a scan referencing Tenant B's repository.
4. Tenant A cannot create a finding referencing Tenant B's scan.
5. Tenant A cannot create an audit event referencing another tenant's user where tenant-local actors are required.
6. An ordinary user cannot create a tenant or elevate their own role.
7. Runtime database role is not owner and does not have `BYPASSRLS`.
8. A pooled connection reused after commit, rollback and exceptions cannot retain prior tenant context.
9. Missing/invalid tenant context denies access.
10. API callers cannot select another tenant by changing request fields or headers.

## Recommended next implementation sequence

1. Decide the user identity / multi-organisation membership model.
2. Design controlled tenant bootstrap and membership lifecycle.
3. Create a new migration with composite tenant-consistent keys and foreign keys.
4. Define RLS policies by operation and role, with explicit `USING` and `WITH CHECK`.
5. Provision separate migration and runtime roles in a disposable PostgreSQL integration environment.
6. Add automated positive and negative integration tests.
7. Only then implement the authenticated tenant-scoped API workflow.

## Change control

This review does not modify the existing migration. Do not edit an already-applied migration; implement corrections as a new, reviewed migration after the identity and membership decisions are settled. This review is not a penetration test or proof of exploitability in a deployed environment.
