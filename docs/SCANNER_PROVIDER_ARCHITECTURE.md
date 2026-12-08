# Scanner provider architecture

Status: provider-neutral queue migration and API/worker integration are implemented on `feature/gitlab-scan-execution-2026-12-08`; automated verification and staging acceptance remain required. This does not authorize external customer scanning.

## Goals

Support GitHub and GitLab through one tenant-scoped scan lifecycle without weakening the current GitHub installation checks or scanner worker trust boundary.

## Invariants

- Every scan job belongs to exactly one workspace and one generic repository record.
- Every scan job has exactly one source provider: GitHub or GitLab. The database enforces this; the API does not rely on UI validation.
- The provider-specific source record and generic repository record must belong to the same tenant.
- A source record is eligible only while connected, active and not archived.
- A worker receives credentials only for the single claimed job. Credentials are short-lived, never persisted in job payloads, never logged and never placed in process arguments.
- GitLab refresh-token rotation is serialized. A failed or invalid refresh moves the connection to reauthorization-required; it must not fall back to stale credentials.
- GitLab instance origins and repository clone URLs are validated against the configured instance. Redirects are disabled for credential-bearing requests.
- A worker lease is checked again when results are submitted. Expired or reassigned leases cannot write results.
- Both providers feed the same normalized scanner result contract and policy evaluation.

## Database transition

Migration `0020_provider_neutral_scan_queue.sql` now performs the provider transition and replaces the SECURITY DEFINER claim function. It:

1. Adds a provider discriminator and nullable provider-specific foreign keys to scan jobs, with a CHECK constraint requiring exactly one provider reference.
2. Adds a generic repository mapping to GitLab project inventory, with a tenant-consistent composite foreign key.
3. Creates generic repository records from validated GitLab clone URLs idempotently.
4. Replaces the scan-claim function in the same transaction so it claims either eligible GitHub or GitLab jobs and returns a provider-discriminated, minimal credential reference.
5. Preserves GitHub installation suspension/disconnection checks and adds GitLab connection/project status checks.
6. Preserves least privilege: the worker executor receives no broad table access beyond the claim function's explicit requirements.
7. Includes cross-tenant, provider exclusivity, disconnected-source, archived-source, concurrent-claim and retry/lease tests.

Do not split this transition into a schema-only release that creates scan jobs the worker cannot safely claim.

## API and worker contract

The authenticated workspace API accepts exactly one GitHub repository ID or GitLab project ID, resolves the active source under membership/RLS, enforces the existing queue quotas and requested-ref validation, then creates a provider-bound scan job. GitLab project admission maps the validated project URL to the shared `app.repositories` identity.

The internal worker claim response contains:
- job and tenant IDs;
- generic repository ID;
- provider discriminator;
- validated clone URL and requested ref;
- a one-job ephemeral credential, or a short-lived opaque credential handle resolved through the authenticated internal API.

It must not include stored ciphertext, refresh tokens, OAuth client secrets, or credentials for other repositories.

The worker validates the provider and clone origin again before checkout, uses Git's askpass helper rather than command-line URL credentials, rejects untrusted origins, keeps tokens out of logs and process arguments, and deletes checkout material after the job.

## Finding identity and rescan reconciliation

A scan run stores immutable observations. A stable finding identity must be independent of the scan-run ID and include tenant, generic repository, scanner, and scanner-specific fingerprint/external identity.

For a completed scanner run:
- upsert observations against the stable finding identity;
- update last-seen and reopen a previously resolved finding if it reappears;
- mark a previously open finding resolved only when that scanner completed successfully and the finding was absent from that complete result set;
- never resolve findings because a scanner failed, timed out, returned malformed output, or was omitted;
- preserve historical scan observations and state-transition audit records;
- avoid cross-repository collisions even when scanners reuse the same external ID.

The migration and implementation must define deterministic handling for duplicate fingerprints, file moves, rule-ID changes, dependency version changes and scanner upgrades before enabling automatic resolution.

## Verification matrix

- GitHub private repository: install, scan, rescan, uninstall/suspend and reject future claims.
- GitLab SaaS private project: OAuth, scan, refresh rotation, rescan, disconnect and reject future claims.
- GitLab self-managed instance: same flow against an explicitly configured HTTPS origin; reject a project URL on a different origin.
- Cross-tenant attempts: repository ID, scan job ID and connection ID from another workspace are rejected.
- Credentials: assert no tokens/ciphertext in API logs, worker logs, job records, process arguments or scanner output.
- Worker safety: redirect, timeout, expired lease, duplicate claim, retry exhaustion, malformed scanner output and cleanup failures.
- Rescan lifecycle: finding persists, finding disappears after complete scan, finding reappears, scanner fails, and only one scanner succeeds.
- Policy: threshold findings fail the gate; scanner failure follows configured policy; unresolved historical observations do not inflate the current scan evaluation.

## Release rule

GitLab scan execution now has queue admission, shared worker claiming, API-side token refresh and provider-aware checkout implementation. It remains unavailable to external testers until CI, UI workflow, GitLab webhook lifecycle, staging provider verification, credential-redaction checks and security acceptance are complete. GitHub scan behavior must remain regression-tested throughout.
