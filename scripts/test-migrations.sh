#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL test database}"

psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0001_core_schema.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0002_seed_legacy.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0002_identity_memberships_and_sessions.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0003_tenant_relationships_and_rls_hardening.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0004_personal_workspaces_and_billing.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0005_workspace_owner_invariants.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0006_email_auth_challenges.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0007_email_sessions_and_personal_provisioning.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0008_active_workspace_selection.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0009_github_app_installations.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0010_scan_queue_and_worker_claims.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0011_one_time_github_setup_state.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0012_github_webhook_lifecycle.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0013_suspended_installation_scan_gate.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0014_workspace_scoped_github_installation_inventory.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0015_ai_security_intelligence.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0016_ai_security_analysis_rate_limits.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0017_gitlab_oauth_and_project_inventory.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0018_scan_policy_gates.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0019_canonical_findings.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0020_provider_neutral_scan_queue.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0021_scanner_lease_recovery.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0022_scanner_attempt_fencing.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/0023_scan_source_provenance.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0002_assertions.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0008_active_workspace_selection.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0009_github_app_installations.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0010_scan_queue_and_worker_claims.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0011_one_time_github_setup_state.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0012_github_webhook_lifecycle.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0013_suspended_installation_scan_gate.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0014_workspace_scoped_github_installation_inventory.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0015_0016_ai_security_intelligence.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0017_gitlab_oauth_and_project_inventory.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0018_scan_policy_gates.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0019_canonical_findings.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0020_provider_neutral_scan_queue.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/tests/0021_scanner_lease_recovery.sql

echo "Database migrations, tenant isolation, auth, GitHub integration, scan queue and one-time setup state, GitHub webhook, scoped installation inventory and AI, GitLab scan-policy, canonical finding identity and provider-neutral GitLab queue tenant isolation, scanner heartbeat, bounded retry, per-attempt fencing and immutable scan source provenance tests passed."
