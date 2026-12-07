# Database migrations

Portable PostgreSQL migrations in plain SQL, applied in lexicographic order.
Never run these against production until release migration review, backup/restore
drill and staging validation are complete.

## Migration sequence

1. `0001_core_schema.sql` — tenant, repository, scan, finding and audit schema.
2. `0002_identity_memberships_and_sessions.sql` — identities, memberships and sessions.
3. `0003_tenant_relationships_and_rls_hardening.sql` — tenant-consistent relationships and forced RLS.
4. `0004_personal_workspaces_and_billing.sql` — workspace types and billing schema foundations.
5. `0005_workspace_owner_invariants.sql` — active workspace owner invariants.
6. `0006_email_auth_challenges.sql` — one-time email challenge storage.
7. `0007_email_sessions_and_personal_provisioning.sql` — verified email auth and personal workspace provisioning.
8. `0008_active_workspace_selection.sql` — session-bound workspace selection.
9. `0009_github_app_installations.sql` — tenant-isolated GitHub App installation and repository inventory.

Installation access tokens are minted only when needed and are not persisted.
The GitHub App private key and state-signing secret must remain server-side.
