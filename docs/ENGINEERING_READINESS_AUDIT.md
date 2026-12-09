# Vorqara Code — Engineering Readiness Audit

**Audit date:** 2026-12-09  
**Audited revision:** `7c1cfd46c292573abdea6646763a181c1e644daf` (`main`)  
**Scope:** Static review of deployment guidance, scanner worker, scanner API, queue/migration, and existing tests. No live provider credentials, staging services, or customer repositories were used.

## Executive summary

The consolidated revision passes all four CI jobs: workspace typecheck/build, API image build, PostgreSQL migration and tenant-isolation tests, and scanner image build/fixture checks.

This is a strong code-level checkpoint, not a beta release approval. The most important remaining engineering risk is runtime isolation of untrusted repository checkouts and scanner processes. The current scanner image runs as an unprivileged Node user and avoids executing repository build scripts, but the image alone does not impose CPU, memory, process, disk, filesystem, or egress boundaries.

## Findings

### P0 — Do not enable external customer scans before runtime isolation is enforced

**Evidence:** `infrastructure/scanner.Dockerfile` sets `USER node`, but does not define runtime controls. `docs/SCANNER_WORKER.md` explicitly lists required deployment controls that are not supplied by the image: read-only root filesystem, bounded writable temp storage, CPU/memory/process/disk/wall-clock limits, no host mounts or Docker socket, no metadata access, and restricted egress.

**Risk:** A hostile or pathological repository can consume excessive resources or exploit an overly permissive runtime. Container image construction and unprivileged UID are not equivalent to a sandbox.

**Required evidence:** A staging runtime configuration or sandbox implementation with enforced resource and network policies; tests showing that limits are effective and that the worker cannot reach PostgreSQL, host services, cloud metadata, or unrelated internal services.

### P1 — Repository size limits are applied after clone

**Evidence:** `workers/scanner/src/index.ts` clones the repository first, removes `.git`, and only then calls `sanitizeRepositoryTree`, which enforces 50,000 files and 512 MiB of regular-file content.

**Risk:** The post-checkout limits do not protect the worker from excessive Git object transfer or temporary disk consumption during clone. Deployment-level disk and wall-clock limits remain essential; the current application-level check is a post-clone guard.

**Required work:** Enforce hard temporary-storage, disk quota and wall-clock limits at the runtime boundary; evaluate a bounded checkout strategy and tests for oversized repositories and pathological Git objects.

### P1 — Worker failure recovery depends on lease expiry

**Evidence:** The worker's outer loop logs checkout/API/processing errors and resumes polling. The queue migration provides a 900-second lease and reclaims expired jobs while attempts remain below three; jobs at the attempt limit are marked failed.

**Risk:** There is no explicit worker failure/heartbeat endpoint in the current worker flow. A job that fails before completion remains running until its lease expires. This delays retries and makes recovery dependent on the lease timeout.

**Required work:** Add an authenticated failure/heartbeat protocol or document and test the lease-only recovery contract. Verify API outages, worker termination, lease expiry, reclaim, maximum attempts, and terminal failure transitions.

### P1 — Scan execution duration and cancellation need end-to-end validation

**Evidence:** Each scanner subprocess has a 180-second timeout; scanners run sequentially. The queue lease is 900 seconds. The worker does not currently demonstrate a cancellation signal from the API or queue to an in-progress subprocess.

**Risk:** The aggregate checkout and scanner duration can approach the lease boundary. Without heartbeat/cancellation tests, long-running jobs may expire and be reclaimed while the original worker is still active.

**Required work:** Test worst-case timing, lease renewal or a safely bounded total job deadline, worker shutdown, cancellation, and stale-worker completion rejection.

### P1 — GitLab integration is not yet beta-verified

**Evidence:** GitLab OAuth PKCE, encrypted token storage/refresh and project inventory exist in code. The release tracker still marks live OAuth and scan acceptance partial; GitLab webhook lifecycle is not evidenced as complete.

**Required work:** Dedicated GitLab test group/project; live OAuth, token refresh/revocation, project disconnect/reconnect, scan, rescan and provider-origin validation tests. Implement and test lifecycle webhooks if required for the beta scope.

### P2 — AI Security Intelligence and remaining MVP workflows are not release-complete

**Evidence:** The release tracker marks live AI provider verification, privacy/retention review, prompt-injection testing and usage controls as pending. AI Patch Assistant, reporting/export and finding exception workflows are not implemented.

**Required work:** Keep these capabilities clearly marked unavailable until implemented and tested. Prioritise based on the agreed beta scope; do not imply they are complete.

### P2 — Operational readiness remains unproven

**Evidence:** The release tracker marks observability, alerting, backup/restore, incident runbooks, staging drills and independent security review as outstanding.

**Required work:** Add health/metrics/logging/alerting, retention policy, backup and restore drill, incident runbooks, and independent security review before public beta.

## Positive controls observed

- Worker uses `execFile` with argument arrays rather than interpolating repository data into a shell command.
- GitHub and GitLab clone URLs are validated against HTTPS provider origins.
- Repository credentials are passed through a temporary Git askpass helper and are not embedded in clone URLs.
- The worker removes the Git metadata directory and symlinks before scanning.
- Repository-provided Semgrep/OSV/Gitleaks configuration files are removed before scanner execution.
- Scanner versions are pinned in the image.
- The worker does not receive database credentials and communicates with the API using a dedicated bearer token.
- API completion checks the tenant, worker identity, job state and unexpired lease.
- Database migrations and CI include tenant-isolation checks.

These controls reduce risk but do not replace deployment-level isolation or live staging acceptance.

## Recommended order of work

1. Define and test the scanner runtime isolation boundary (highest priority).
2. Close the checkout resource-consumption and worker lease/recovery gaps.
3. Add controlled end-to-end GitHub and GitLab staging acceptance.
4. Finish finding lifecycle, GitLab lifecycle, AI privacy/prompt-injection and usage tests.
5. Add operations, backup/restore, alerting and incident readiness.
6. Decide which remaining MVP workflows are required for the first limited beta.
7. Obtain independent security review and explicit beta release approval.

## Release decision

**Current decision: Not approved for external customer repositories.**

The main branch is build- and CI-validated. It is not yet runtime-isolated, staging-accepted, operationally ready, or independently reviewed. No paid infrastructure, DNS, production credentials, production migrations, customer repository connections, or production deployment were changed as part of this audit.
