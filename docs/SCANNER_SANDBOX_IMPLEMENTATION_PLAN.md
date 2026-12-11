# Scanner Sandbox Implementation Plan

**Status:** Engineering plan only. No sandbox provider selected, connected, provisioned or paid.
**Release gate:** Customer-controlled repositories remain blocked until the per-attempt sandbox is implemented and independently accepted.
**Current state:** The scanner worker still checks out and executes tools in one shared, long-lived worker container. Per-process environment allowlisting, container hardening and attempt fencing are defense in depth, not per-scan isolation.

## 1. Target architecture

Separate the trusted control plane from the untrusted scanner workload:

1. **API / queue (trusted):** authenticate worker orchestration, claim one job and issue a per-attempt UUID fencing token.
2. **Trusted checkout broker:** resolve and record the immutable commit SHA; obtain a narrowly scoped, read-only, short-lived repository credential; fetch the source snapshot under strict transfer/time budgets.
3. **Snapshot handoff:** remove Git metadata, credential helpers, askpass files, Git config, symlinks and unsupported filesystem entries. Produce a bounded archive with a manifest and digest. Do not pass the provider token or Git metadata to the sandbox.
4. **Sandbox orchestrator (trusted):** create exactly one disposable execution boundary for each job attempt, apply quotas and deny-by-default egress before the workload starts, transfer the source snapshot read-only, and collect bounded structured output.
5. **Scanner guest (untrusted):** run pinned Semgrep, OSV-Scanner and Gitleaks against the read-only source with private quota-limited scratch. It receives no API token, repository token, database URL, cloud credentials, provider refresh token or other tenant data.
6. **Result broker (trusted):** validate output size/schema/tool identities and current job/tenant/attempt token, persist results, then invalidate the lease token.
7. **Cleanup controller:** destroy the sandbox and scratch after success, failure, timeout, cancellation, lease loss and orchestrator restart recovery. Record cleanup outcome without storing source content or secrets.

The sandbox must never be given a Docker/container-runtime socket, host mount, host PID/network namespace, privileged capability, metadata access or direct database route.

## 2. Checkout and source-transfer controls

The current file-count preflight (50,000 files) is not a byte limit. The 512 MiB regular-file check currently happens after materialization and cannot protect the fetch itself.

Before sandbox handoff:
- Pin the exact commit SHA and persist it with the scan attempt.
- Enforce an overall wall-clock deadline, network-byte budget, archive-byte budget and file-count budget during fetch/pack creation, not only after checkout.
- Reject unsupported Git objects, submodules, symlinks and malformed paths; do not silently omit files.
- Never use 'git ls-tree -l' as a size preflight: it can lazy-fetch blobs in a partial clone.
- Ensure archive extraction cannot write outside the destination, follow links, overwrite runtime files or create device/FIFO/socket entries.
- Mark any budget or transfer violation as incomplete/failed with a safe reason code; never represent a partial source scan as clean.
- Hash the immutable archive and verify the digest at the sandbox boundary.

A hard byte budget must be enforced by the fetch/pack process and the runtime/container boundary. Git tree metadata alone does not reveal aggregate blob size.

## 3. Scanner image and network policy

Prefer a prebuilt, immutable scanner image pinned by digest. Preload and pin:
- Scanner binaries and versions.
- Semgrep rulesets and local policy.
- OSV vulnerability database snapshot or a controlled update artifact.
- Gitleaks configuration.

The scanner guest should run with network disabled by default. The current Semgrep p/default configuration and OSV database behavior may require external retrieval; resolve this before denying egress by supplying reviewed, versioned local artifacts or a narrowly scoped trusted update path. Do not silently allow arbitrary internet access to preserve current behavior.

Test IPv4/IPv6, DNS rebinding, redirects, proxy bypass, loopback, RFC1918, link-local, cloud metadata, host gateway and platform service destinations. Checkout egress belongs only to the trusted fetch stage and must be restricted to the selected Git provider.

## 4. Runtime adapter boundary

Implement a provider-neutral interface in the trusted orchestration layer. It should expose only the minimum lifecycle operations:
- create an execution boundary for a specific job/attempt and immutable image digest;
- upload or attach a bounded, read-only source snapshot;
- execute a fixed scanner entrypoint with fixed arguments and explicit quotas/network policy;
- retrieve bounded structured output;
- terminate and destroy the boundary;
- query lifecycle state after orchestrator restart.

The adapter must not expose a generic arbitrary-command facility to API callers or users. Scanner command names and arguments remain fixed in trusted code. Provider-specific credentials stay in the orchestrator secret store and never enter the guest.

Any local development adapter must be explicitly development-only, disabled in production, and restricted to synthetic fixtures. It is not an acceptable production isolation provider.

## 5. Candidate evaluation (not a selection)

The existing desk evaluation identifies Modal Sandboxes as the first cost-sensitive technical candidate to investigate and Vercel Sandbox as a strong alternative. No provider is selected by this plan.

For a controlled proof:
- Verify the exact per-sandbox isolation primitive and image support.
- Set deny-all network policy before guest start.
- Confirm no credential is injected into the guest.
- Verify hard CPU, memory, PID, disk and wall-clock quotas.
- Test termination and cleanup after worker crash and API timeout.
- Measure startup latency and representative small/medium/maximum source costs.
- Re-check commercial terms, region, data processing, retention and support terms before use.

A free allowance or included credit is not spend authorization. No account creation, credential exchange, resource provisioning or paid test is included in this work.

## 6. Required adversarial acceptance tests

1. A malicious repository cannot read the orchestrator environment, API token, repository token, host files or another tenant's snapshot.
2. A compromised scanner cannot inspect sibling processes, namespaces, filesystems or concurrent scans.
3. A guest cannot access metadata, loopback services, private ranges, host gateway, database, API internals or arbitrary internet destinations.
4. Redirects, DNS rebinding, IPv6, proxy variables and alternate protocols cannot bypass egress policy.
5. Oversized packfiles, slow transfers, excessive file counts, decompression bombs and disk exhaustion terminate within enforced budgets.
6. Fork bombs, memory exhaustion, excessive file descriptors and long-running child processes are contained and cleaned up.
7. Symlink/path traversal/device/FIFO/socket archive entries cannot escape or alter the source mount.
8. A stale attempt cannot heartbeat, report failure, submit results or mutate findings after lease invalidation/reclaim.
9. Sandbox termination and cleanup work after success, tool failure, timeout, cancellation, worker restart and orchestrator crash.
10. Partial tool execution or partial source transfer never produces a clean scan or auto-resolves historical findings.
11. Output size, finding count, JSON depth and field lengths are bounded before persistence.
12. Repeated tests demonstrate no cross-job cache, writable filesystem, process or credential reuse.

## 7. Delivery sequence and gates

| Stage | Deliverable | Gate |
|---|---|---|
| A | Finalize provider-neutral adapter contract, snapshot format, quotas and no-egress scanner artifact strategy | Design review; no provider selected |
| B | Implement trusted checkout/snapshot broker with byte/time limits and immutable commit provenance | Unit + adversarial archive/transfer tests |
| C | Implement one provider adapter and disposable guest lifecycle | Synthetic repositories only; no customer scans |
| D | Implement bounded result/cleanup broker and attempt-token integration | Crash/retry/stale-attempt integration tests |
| E | Run adversarial staging suite and cost/privacy review | Independent security review and owner approval |
| F | Enable a restricted beta allowlist | Explicit release authorization only |

## 8. Explicitly out of scope until approved

- No paid service, account, domain, DNS or hosting changes.
- No customer repository connections or scans.
- No production deployment or migration.
- No weakening of egress restrictions to make scanner behavior pass.
- No claiming that the existing worker container is a per-scan sandbox.

See PER_SCAN_ISOLATION_CONTRACT.md, SANDBOX_RUNTIME_EVALUATION_2026-12-09.md and RELEASE_ACCEPTANCE_TRACKER.md for the binding acceptance requirements and current release status.
