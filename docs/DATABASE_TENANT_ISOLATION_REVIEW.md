# Vorqara Code — Database Tenant-Isolation Review

Review date: 2026-12-04
Baseline reviewed: `migrations/0001_core_schema.sql`
Follow-up migrations: `0002_identity_memberships_and_sessions.sql`, `0003_tenant_relationships_and_rls_hardening.sql`

## Current assessment

The initial schema in migration 0001 was not sufficient for production multi-tenant isolation. The follow-up migrations now introduce global identities, tenant memberships, opaque refresh-session storage, invitation records, composite tenant-aware foreign keys, explicit write checks for the legacy tenant/user tables, and FORCE ROW LEVEL SECURITY.

These are database-layer improvements, not a complete authentication system. No authenticated request pipeline, invitation delivery, session rotation endpoint, organisation bootstrap service, or production runtime database role has been implemented yet. Do not connect customer repositories or store customer source code until the remaining blockers below are resolved and tested.

## Changes implemented in follow-up migrations

- **Identity model:** global `app.identities` separated from `app.tenant_memberships`; a person can belong to multiple organisations with a role per membership.
- **Legacy migration:** existing `app.users` IDs are preserved as identity IDs and copied into memberships. Existing password hashes are carried forward. Email addresses are deliberately not marked verified by the migration.
- **Case-insensitive email uniqueness:** duplicate legacy addresses that differ only by case cause migration 0002 to stop with an actionable error rather than silently merge accounts.
- **Sessions:** `app.auth_sessions` stores only a 32-byte refresh-token hash, with expiry and revocation metadata.
- **Invitations:** tenant-scoped invitation records store token hashes and restrict invited roles to admin/member/viewer; owner transfer is not an invitation role.
- **Tenant-consistent references:** scans must reference repositories in the same tenant; findings must reference scans in the same tenant; audit actors must be identities with a membership in the event's tenant.
- **Audit retention:** deleting a tenant is restricted while audit history exists.
- **RLS:** explicit `WITH CHECK` policies are applied to legacy tenants/users; all protected tables have FORCE ROW LEVEL SECURITY.

## Remaining blockers

### DB-01 — Trusted identity-to-tenant resolution is not implemented
Severity: Critical

`DatabaseService.withTenant(tenantId, fn)` accepts a tenant ID argument. It does not itself prove that the current identity belongs to that tenant or has the required role. The future request pipeline must authenticate the session, resolve an active membership from trusted server-side data, enforce role permissions, and only then set transaction-local identity and tenant context. Client-supplied tenant IDs must never establish authority.

### DB-02 — Bootstrap and privileged membership lifecycle
Severity: High

The schema does not yet implement secure first-organisation creation, ownership transfer, membership suspension/removal, invitation acceptance, or role-change authorization. Ordinary members must not be able to create tenants, invite owners, or elevate their own role.

### DB-03 — Runtime database role is not yet proven safe
Severity: High

Migration 0001 creates `vorqara_app NOLOGIN`, but no production login role or role-membership provisioning has been implemented. The eventual runtime connection must not be a superuser, table owner, or `BYPASSRLS` role, and must not be able to assume migration/owner roles. CI currently exercises the non-login application role under RLS, not the final deployed role topology.

### DB-04 — Session resolution and account recovery are not implemented
Severity: High

The session table is storage only. Secure token issuance, refresh rotation, reuse detection, revocation, email verification, password reset, rate limiting, and account recovery still require API implementation and tests. No session cookie or login endpoint should be considered available yet.

### DB-05 — Transaction helper integration tests remain incomplete
Severity: Medium

The tenant helper now validates UUID syntax, uses transaction-local context, rolls back on callback errors, and discards a connection if rollback fails. Dedicated integration tests for commit/rollback/pool reuse and identity-plus-tenant context still need to be added.

## Automated checks

The CI workflow now includes a disposable PostgreSQL 16 service and runs the three migrations plus smoke assertions. The assertions cover:

1. Legacy user-to-identity and membership migration.
2. No automatic email-verification claim.
3. Cross-tenant repository-to-scan references are rejected by composite foreign keys.
4. Identity, membership and legacy-user reads are restricted by RLS context.
5. FORCE ROW LEVEL SECURITY is enabled on protected data.

These are foundational smoke tests, not a full authorization test suite or penetration test. Expand them to cover INSERT/UPDATE/DELETE policy behaviour, all protected tables, membership role boundaries, audit integrity, invitation abuse, session revocation, and pooled connection reuse.

## Migration and production safeguards

- Never edit a migration that has been applied; create a new forward-only migration.
- Apply migrations only to disposable CI databases during development.
- Before any staging or production migration, take a verified backup and rehearse restore.
- Run a preflight query for duplicate case-insensitive emails and cross-tenant references.
- Use a separate migration owner and restricted runtime role.
- Do not run production migrations until the full migration chain and rollback/restore procedure have been reviewed.
- No production database was modified by this repository work.
