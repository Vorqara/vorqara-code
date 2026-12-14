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
10. `0010_scan_queue_and_worker_claims.sql` — durable tenant-owned scan jobs and an atomic, leased worker claim function.
11. `0011_one_time_github_setup_state.sql` — tenant-bound, expiring, one-time GitHub installation callback nonces.
12. `0012_github_webhook_lifecycle.sql` — signed GitHub lifecycle webhook delivery ledger and tenant resolver.
13. `0013_suspended_installation_scan_gate.sql` — prevents worker claims for suspended or disconnected GitHub installations.
14. `0014_workspace_scoped_github_installation_inventory.sql` — exposes only current-workspace GitHub installation metadata through a narrow SECURITY DEFINER function for repository refresh.
15. `0015_ai_security_intelligence.sql` — tenant-owned, RLS-protected, auditable AI finding analyses.
16. `0016_ai_security_analysis_rate_limits.sql` — atomic per-identity, per-workspace AI request limits.
17. `0017_gitlab_oauth_and_project_inventory.sql` — tenant-scoped GitLab OAuth state, encrypted-token connection records and project inventory.
18. `0018_scan_policy_gates.sql` — workspace policy configuration, RLS-protected scan gate evaluations and per-job gate status.
19. `0019_canonical_findings.sql` — stable tenant/repository/tool finding identities and links from per-scan observations.
20. `0020_provider_neutral_scan_queue.sql` — shared GitHub/GitLab job admission and leased worker claims; GitLab credentials remain encrypted and are resolved by the API.
21. `0021_scanner_lease_recovery.sql` — authenticated lease heartbeats and worker failure reports, with bounded retry backoff and terminal failure after three attempts.
22. `0022_scanner_attempt_fencing.sql` — per-attempt UUID fencing carried through claim, heartbeat, failure and result acceptance.
23. `0023_scan_source_provenance.sql` — records the exact Git commit object ID used to produce accepted scan results.

## Disposable database verification

Run only against a disposable PostgreSQL database:

```bash
DATABASE_URL="postgresql://..." npm run test:migrations
```

The CI workflow applies all migrations, seeds legacy rows, verifies tenant-aware
foreign keys and forced RLS, checks the restricted application role, validates
workspace selection/session rotation, tests GitHub repository isolation, and
checks atomic provider-neutral scan job claims through the dedicated worker executor, including GitLab project and connection scope, one-time callback-state consumption, signed webhook ledger permissions, restricted workspace-scoped installation inventory access, and scanner lease heartbeat/retry/per-attempt stale-worker fencing behavior and source commit format enforcement.

## Tenant isolation model

- Every tenant-owned record carries a tenant ID.
- Cross-tenant relationships are prevented with composite foreign keys.
- RLS is enabled and forced on tenant-owned tables.
- Tenant and identity context is transaction-local.
- Request handlers must resolve active membership before tenant SQL.
- The API runtime must not own tenant tables and must not have BYPASSRLS.
- The worker executor is a separate NOLOGIN BYPASSRLS principal. It owns only a
  narrow SECURITY DEFINER claim function; the worker cannot connect directly to
  PostgreSQL and receives only a leased job through the authenticated API.
- Installation tokens are short-lived and must never be persisted or logged.
- Audit records are retained according to an explicit policy.

## Rules for new migrations

1. Never modify an applied migration; add a new numbered file.
2. Never drop columns or tables that hold user data without a reviewed,
   reversible migration and backup/restore plan.
3. Any new tenant-owned table must enable and force RLS, define policies, and
   include tenant-consistent foreign keys in the same migration.
4. Include migration tests with representative legacy data and restricted
   runtime-role checks.
5. Do not seed commercial prices, quotas or entitlements until product
   infrastructure and AI costs have been measured near launch.
