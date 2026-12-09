# Scanner provider architecture

Status: provider-neutral queue migration and API/worker integration are implemented on `feature/gitlab-scan-execution-2026-12-08`. Scanner processes still run inside a shared long-lived worker container: there is no disposable per-scan execution boundary yet. Process environment allowlisting and worker-container hardening are defense in depth, not sandbox isolation. Automated verification is running; staging provider acceptance, dashboard controls, webhook lifecycle and independent security review remain outstanding. This does not authorize external customer scanning.

## Invariants

- Every scan job belongs to exactly one workspace and one generic repository record.
- Every scan job has exactly one source provider: GitHub or GitLab. The database enforces provider/reference exclusivity.
- The provider-specific source record and generic repository record belong to the same tenant.
- A source record is eligible only while connected, active and not archived. GitHub installation suspension is also enforced.
- A worker receives credentials only for the single claimed job. Credentials are never persisted in queue rows, logged or placed in process arguments.
- GitLab refresh-token rotation is serialized. Failed refresh moves the connection to reauthorization-required; stale credentials are not used.
- GitLab clone origins are checked against the configured HTTPS instance by both API metadata validation and worker-side URL validation.
- A worker lease is checked again when results are submitted. Expired or reassigned leases cannot write results.
- Both providers use the same normalized scanner result contract and finding lifecycle.

## Database transition

Migration `0020_provider_neutral_scan_queue.sql`:
1. Adds a provider discriminator and nullable GitHub/GitLab foreign keys to scan jobs, with a CHECK constraint requiring exactly one provider reference.
2. Preserves the generic `app.repositories` identity used by canonical findings. GitLab repository identities are inserted idempotently at scan admission using the tenant and validated clone URL.
3. Replaces the SECURITY DEFINER claim function to return provider, clone URL, requested ref and only the GitLab connection reference needed by the API.
4. Preserves GitHub installation suspension/disconnection checks and adds GitLab project/connection status checks.
5. Grants the worker executor only the GitLab metadata reads required by the claim function. It receives no GitLab token ciphertext.

The migration test claims a GitLab job through the same worker boundary and checks its tenant, project, connection, clone URL and provider-specific null fields. Existing migration tests continue to cover tenant isolation and the GitHub claim path.

## API and worker contract

The authenticated workspace API accepts exactly one GitHub repository ID or GitLab project ID, resolves the active source under membership/RLS, enforces existing queue quotas and requested-ref validation, and creates a provider-bound job. GitLab project admission creates or reuses the tenant's generic repository identity.

The internal worker claim response contains job/tenant/repository IDs, provider, clone URL, requested ref and one ephemeral repository token. For GitLab, the API resolves the token by the claimed tenant and connection ID, refreshes it when needed, and rotates encrypted token material. It never returns stored ciphertext, refresh tokens or OAuth client secrets.

The worker validates the provider and clone origin again, disables Git HTTP redirects, uses Git askpass rather than command-line URL credentials, and deletes checkout material after the job. The worker API credential remains separate from repository credentials.

## Finding identity and rescan reconciliation

A scan run stores immutable observations. A stable finding identity is independent of the scan-run ID and includes tenant, generic repository, scanner and scanner-specific fingerprint/external identity.

For a completed scanner run:
- upsert observations against the stable finding identity;
- update last-seen and reopen a previously resolved finding if it reappears;
- mark a previously open finding resolved only when that scanner completed successfully and the finding was absent from that complete result set;
- never resolve findings because a scanner failed, timed out, returned malformed output or was omitted;
- preserve historical scan observations and state-transition audit records;
- avoid cross-repository collisions even when scanners reuse the same external ID.

## Remaining verification

- GitHub and GitLab SaaS private-project scan/rescan with real provider credentials.
- GitLab self-managed origin and token refresh verification.
- Cross-tenant attempts against repository, job and connection IDs.
- Credential redaction in API and worker logs, process environment and temporary files.
- Lease expiry, retry exhaustion, worker crash and scanner failure behavior.
- GitLab disconnect/archive handling and webhook-triggered queue admission.
- UI scan controls and dashboard status display.
- Deployment-level CPU, memory, disk, process and network isolation.
- Independent security review and staging acceptance.

## Release rule

GitLab scan execution is not ready for external testers until CI, UI workflow, webhook lifecycle, staging provider verification, credential-redaction checks and security acceptance are complete. GitHub scan behavior must remain regression-tested throughout.
