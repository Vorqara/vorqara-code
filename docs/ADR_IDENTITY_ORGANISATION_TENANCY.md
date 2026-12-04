# Architecture Decision Record: Identity, Organisations and Tenant Context

- Status: Accepted for implementation planning
- Date: 2026-12-04
- Scope: Vorqara Code standalone SaaS
- Decision owners: Vorqara Technologies

## Context

The initial schema stores a password hash and one tenant ID directly on each user. Email is globally unique. This conflates a human identity with membership in an organisation and prevents one person from securely belonging to multiple customer organisations. More importantly, the current API has no authenticated request pipeline. A tenant ID passed by a caller must never be treated as proof of membership.

## Decision

Separate global identity from organisation membership.

1. `identities` represents a human login identity. It owns the canonical, normalised email address and authentication credential references.
2. `organisations` (the tenant boundary) represents a customer workspace.
3. `memberships` binds an identity to an organisation and carries the organisation-scoped role and membership state.
4. A user may have memberships in multiple organisations. Every organisation-scoped API operation requires a verified identity and an active membership.
5. The active organisation selector is only a request to select context. The API resolves it against the authenticated identity's active memberships and derives the tenant UUID server-side.
6. The database transaction helper accepts only a tenant UUID returned by this trusted membership-resolution path. Client-supplied tenant IDs are never passed directly to RLS context.
7. Role assignment is organisation-scoped. Only an authorised owner/admin workflow can invite members or change roles; self-registration cannot create an organisation owner.
8. Initial authentication should support secure email verification and short-lived sessions. The implementation must use a vetted password-hashing primitive (Argon2id preferred) and signed, short-lived access tokens with rotation/revocation strategy for refresh sessions. Never store plaintext passwords, API tokens, provider secrets or refresh tokens.
9. Design the auth boundary to support enterprise OIDC/SAML SSO later without changing organisation membership semantics. MFA must be supported before general availability; do not claim it exists until implemented and tested.

## Tenant data model requirements

- Every tenant-owned table has a non-null `tenant_id`.
- Every relationship between tenant-owned records is tenant-consistent, enforced with composite unique keys and composite foreign keys where supported.
- Every tenant-owned table has RLS enabled and forced where compatible with the migration/runtime role model.
- RLS policies include both `USING` and `WITH CHECK` for operations that write rows.
- The API runtime role must not own tenant tables and must not have `BYPASSRLS`.
- Migration owner and runtime roles are separate. Runtime privileges are least-privilege and reviewed.
- Tenant context is transaction-local and set only after authentication and membership resolution.
- Audit records are append-only for the runtime role and have an explicit retention/offboarding policy.
- Cross-tenant reads, writes, joins, references and guessed UUIDs must be tested as denied.

## Authentication and session requirements

- Verify email ownership before activating an account.
- Use secure, HttpOnly, SameSite cookies for browser sessions; apply CSRF protection where cookie-authenticated state changes require it.
- Enforce origin/redirect allowlists and rate limits on login, verification, recovery and invitation endpoints.
- Hash passwords with Argon2id using current OWASP-recommended parameters; use constant-time verification through a maintained library.
- Store refresh-session hashes, rotate on use, detect reuse, and revoke on logout, credential reset or administrator action.
- Require MFA for privileged organisation roles before production general availability.
- Never log credentials, session tokens, authorisation headers, repository contents or source-code secrets.
- Build an auditable organisation invitation and role-change workflow.

## Migration strategy

The current `app.users` table must not be reinterpreted in place without a reviewed migration plan. The migration must:
1. Preserve existing records and IDs where practical.
2. Create identity records from existing users using normalised email.
3. Create membership records preserving tenant and role.
4. Detect duplicate/conflicting email records before applying global identity uniqueness.
5. Replace tenant-unsafe foreign keys with tenant-consistent constraints.
6. Add explicit RLS policies and verify runtime-role behaviour.
7. Include rollback/restore instructions and be tested against a disposable PostgreSQL database containing representative legacy rows.

No production migration may run until preflight, backup/restore and cross-tenant integration tests pass.

## Acceptance criteria

- One identity can belong to multiple organisations without sharing data across them.
- An authenticated user cannot select an organisation for which they lack an active membership.
- Tenant context is never derived from an untrusted request field alone.
- A user from organisation A cannot read, modify, delete, reference or infer organisation B's tenant-owned records.
- A normal runtime DB connection cannot bypass RLS or alter audit history.
- Session expiry, rotation, logout, revocation, invitation expiry and role changes are tested.
- Security events are audited without recording secrets.
- Migration is repeatable in CI and verified against PostgreSQL, not only typechecked.

## Consequences

This adds schema and auth complexity, but it is the correct foundation for a multi-tenant enterprise SaaS product and avoids a costly single-tenant-user redesign later. It does not imply that authentication, MFA, SSO or tenant isolation are currently implemented.
