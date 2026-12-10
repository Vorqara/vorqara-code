# Per-Scan Execution Isolation Contract

**Status:** Design and acceptance criteria only. No runtime provider is selected or provisioned.
**Release gate:** This contract must be implemented and independently tested before any customer-controlled repository is scanned.

## 1. Security objective

Treat every repository, branch, commit, manifest, source file, archive, scanner input and scanner output as untrusted. A scan must not allow repository-controlled content or a compromised scanner process to read another tenant's data, obtain platform credentials, reach internal services, persist beyond its job, or exhaust shared host resources.

A worker container is a packaging boundary, not a per-scan security boundary. Environment-variable allowlisting is defense in depth, not a sandbox. The design must not rely on either as the isolation primitive.

## 2. Required trust boundaries

The control plane (API, queue, database and provider-token broker) is trusted relative to scan workloads. The scan execution environment is untrusted and disposable.

The control plane must:
- Authenticate the worker/orchestrator and authorize one specific job, tenant and attempt.
- Resolve the exact repository identity and immutable commit to scan.
- Issue a narrowly scoped, short-lived checkout credential only to a trusted checkout stage.
- Never place database credentials, API service tokens, cloud credentials, signing keys, provider refresh tokens or other tenants' data in the scan environment.
- Accept results only from the currently leased job attempt and validate size, schema, tenant, job and tool identity.
- Destroy the execution environment and revoke/expire job credentials after completion, failure, cancellation or lease loss.

The scan environment must:
- Receive only the checked-out source snapshot and the minimum scanner binaries/configuration needed for the job.
- Have no control-plane database access, Docker/container-runtime socket, host filesystem mount, host PID/network namespace, cloud metadata access or privileged capabilities.
- Be unable to inspect sibling jobs, other tenants, worker process memory or host secrets.
- Be ephemeral: no reuse of writable state, credentials, caches or filesystem between jobs.

## 3. Isolation acceptance requirements

A candidate runtime is acceptable only if all requirements below can be demonstrated in a staging proof, not merely asserted by product documentation.

### 3.1 Workload and filesystem isolation
- A unique execution boundary is created per scan attempt (not merely per long-lived worker).
- The source snapshot is mounted or copied read-only into the scanner boundary.
- Writable scratch space is private to that attempt, size-limited, and destroyed afterward.
- No host path, home directory, runtime socket, credentials directory or shared writable cache is mounted.
- The workload runs as an unprivileged identity with all unnecessary capabilities removed.
- The boundary is destroyed on success, failure, timeout, cancellation and orchestrator restart recovery.

### 3.2 Resource and time limits
- CPU, memory, process count, disk usage, open files and wall-clock execution time have hard enforceable limits.
- Checkout has separate bounded network, time and disk budgets; limits are enforced while data is being received, not only after clone completes.
- A repository that exceeds a limit is marked as an incomplete/failed scan with a safe reason code. It must never be reported as a clean scan.
- Output size and finding counts are bounded before API persistence.
- Concurrency limits prevent aggregate resource exhaustion. Until per-job resource isolation is proven, scanner concurrency remains one per worker.

### 3.3 Network isolation
- Default network policy is deny.
- Checkout network access is separated from scanner execution. A trusted fetch stage may reach only approved Git provider endpoints through controlled egress.
- Scanner execution has no general internet egress unless a documented scanner feature strictly requires it; any exception is domain/protocol restricted and tested.
- Block loopback access to control-plane sidecars, private address ranges, link-local ranges, cloud metadata endpoints, cluster/service networks, host gateways and internal DNS where not explicitly required.
- DNS rebinding, redirects, IPv4/IPv6 alternate paths and proxy bypass attempts are included in tests.
- The workload cannot contact another tenant's job or internal application endpoint.

### 3.4 Credential handling
- Provider credentials are available only to the trusted checkout component and never to scanner subprocesses.
- Prefer provider-native short-lived, repository-scoped, read-only credentials.
- Credentials are not written into source, command arguments, scanner environment, logs, artifacts or error messages.
- Askpass/helper files are private, short-lived and removed immediately after checkout; the checkout process is terminated before scanners start.
- Cancellation and cleanup revoke credentials where the provider supports revocation; otherwise their lifetime must be bounded and expiry documented.
- Tests inspect process environments, arguments, filesystem and logs for credential leakage.

### 3.5 Lifecycle and stale-worker safety
- Every attempt has a unique attempt identifier and lease owner.
- Heartbeats currently renew a live lease for the matching tenant, job and process-unique worker identity. **A distinct per-attempt fencing token is not yet implemented**; add it to the claim response and require it on heartbeat, failure and result submission before claiming full stale-attempt fencing.
- Lease loss or cancellation stops the workload and prevents result submission.
- A stale worker cannot overwrite results or mark a newer attempt complete.
- Orchestrator restart recovery reconciles abandoned workloads and removes orphaned execution environments.
- Cleanup is idempotent and independently retried if the orchestrator crashes during teardown.

## 4. Required adversarial acceptance tests

A staging proof must demonstrate, with recorded evidence:

1. A malicious repository cannot read a canary file placed in the host or control-plane environment.
2. Two simultaneous test jobs cannot read each other's source, scratch files, process metadata or credentials.
3. Scanner code cannot access the Docker/container runtime socket or host mounts.
4. Scanner code cannot reach metadata services, private control-plane addresses, host gateways or another tenant's services over IPv4 or IPv6.
5. Checkout cannot exceed configured disk, network or time budgets; the limit is enforced during transfer.
6. Fork bombs, process floods, memory exhaustion, oversized files, deep directory trees, symlink escapes and decompression bombs are contained by hard limits.
7. A job timeout, cancellation, worker crash and lease expiry all stop execution and clean up the environment.
8. A stale attempt cannot renew a lease, upload results or alter the state of a newer attempt.
9. Credentials do not appear in scanner environment variables, arguments, filesystem after checkout, logs, artifacts or error responses.
10. A failed or partial scanner run is never represented as a successful clean scan.
11. Repeated jobs show no residual writable state or cross-job cache leakage.
12. Audit events identify tenant, job, attempt, runtime profile, policy version, start/end, outcome and cleanup result without storing secrets or source contents.

Tests must include hostile repository fixtures and network probes. A successful image build or a passing unit test suite is not evidence that these isolation properties hold.

## 5. Reference execution sequence

1. API admits a scan after tenant authorization and policy checks.
2. Queue creates a job with immutable repository/commit identity and attempt metadata.
3. Trusted orchestrator claims the lease and requests a one-job checkout capability.
4. Trusted checkout stage fetches the exact commit under bounded network, disk and time budgets.
5. Checkout credential is removed/revoked; source snapshot is made read-only.
6. Orchestrator starts a fresh per-attempt isolation boundary with explicit CPU, memory, PID, disk and wall-clock quotas, plus deny-by-default network policy.
7. Scanner tools execute without provider or platform credentials.
8. Orchestrator validates and submits bounded normalized results against the current lease.
9. Runtime boundary and writable scratch are destroyed; cleanup outcome is recorded.
10. Queue state is finalized or safely retried according to bounded retry policy.

The checkout stage and scanner stage must not share a credential-bearing process. The design may use separate isolated stages or a trusted fetch broker, but scanner code must never receive the checkout credential.

## 6. Runtime selection scorecard

Do not select a vendor based on marketing claims alone. Evaluate candidate runtimes against:
- Per-job isolation primitive and threat model (microVM, hardened sandbox, or equivalent).
- Enforceable CPU, memory, disk, PID and wall-clock quotas.
- Network policy controls, including metadata and private-network blocking.
- Read-only input and private writable scratch support.
- Non-root execution, capability restrictions and no host socket/mount requirement.
- Lifecycle API, cancellation, crash cleanup and orphan detection.
- Region/data-residency options, auditability and incident support.
- Startup latency and expected concurrent-job economics.
- Current pricing, minimum commitments, free-tier restrictions and likely spend at the expected scan volume.
- Ability to run the existing pinned scanner binaries and trusted configuration.

A provider must pass every mandatory security requirement before cost or convenience is used as a deciding factor. No paid resource may be provisioned without explicit budget approval.

## 7. Current implementation gap

As of this design:
- Scanner tools execute in a shared long-lived worker container.
- Process environment allowlisting reduces accidental secret inheritance but is not a separate trust boundary.
- The deployment Docker template is a hardening baseline only; it is not a per-job sandbox.
- Repository file-count and size checks currently happen after clone, so they do not prevent clone-time disk/network exhaustion.
- A real egress-filtered network/proxy and per-job writable filesystem quotas have not been deployed or verified.

Therefore external customer repositories remain blocked. Do not mark this gate complete until the adversarial staging evidence and independent security review are recorded.

## 8. Evidence required for release sign-off

The release record must include:
- Chosen runtime and pinned configuration/version.
- Threat model and architecture diagram.
- Exact resource and network policies.
- Automated adversarial test results and relevant logs.
- Proof of cross-job and cross-tenant isolation.
- Cleanup/recovery test results, including orchestrator crash scenarios.
- Cost estimate and approved budget.
- Independent reviewer identity, findings and remediation status.
- Explicit release decision by an authorized owner.
