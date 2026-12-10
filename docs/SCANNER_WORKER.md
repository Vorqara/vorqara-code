# Scanner worker operations

The scanner worker is an outbound-only service. It polls the API using a dedicated
bearer token, receives one leased job at a time, checks out the selected GitHub
or GitLab ref with a one-job short-lived repository credential, runs pinned
security tools, and posts normalized findings to the API.

## Build

Run from the repository root:

```bash
docker build -f infrastructure/scanner.Dockerfile -t vorqara-code-scanner .
```

Pinned toolchain:
- Semgrep 1.188.0
- OSV-Scanner 2.7.1
- Gitleaks 8.30.1

The worker image runs as the unprivileged `node` user. It does not mount the
Docker socket, receive database credentials, run package manager scripts from
the scanned repository, or execute repository-provided build/test commands.
Each checkout is temporary and removed after the job. Symlinks are removed
before scanning. Checkout requests a shallow, blobless partial fetch and counts
the immutable Git tree entries before materializing file contents. It fails
closed if the provider does not support partial-clone filtering, tree metadata
is malformed, a submodule is present, or the tree exceeds 50,000 files.

The 512 MiB checked-out file-content limit is still enforced after checkout.
Git's tree entries do not contain blob sizes; asking Git to display blob sizes
can cause missing blobs in a partial clone to be fetched on demand. Therefore
this preflight does not claim to enforce the byte limit before transfer.
Hard disk, network, CPU and wall-clock quotas enforced by the per-scan runtime
remain mandatory to contain oversized or malicious repositories.

## Runtime settings

- `SCANNER_API_BASE_URL`: API origin; HTTPS required outside localhost.
- `SCANNER_API_TOKEN`: random secret with at least 32 characters; shared only
  with the API and this worker.
- Worker identity: generated uniquely for each worker process at startup; do not configure a stable ID. This prevents a restarted or duplicate process from reusing another process's lease identity.
- `SCANNER_POLL_INTERVAL_MS`: optional idle polling delay (2–30 seconds).
- `SCANNER_GITLAB_BASE_URL`: GitLab HTTPS origin used to validate clone URLs;
  defaults to `https://gitlab.com`. For self-managed GitLab, set it to exactly
  the same origin as the API's `GITLAB_BASE_URL`.

The API's internal scanner routes are not browser routes. Protect them with the
worker bearer token and network-level access controls where available. Never
place a GitHub installation token or GitLab OAuth access token in a URL, log
line, database row, process argument or persistent volume. The API resolves
GitLab tokens by the claimed tenant and connection, serializes refresh-token
rotation, and returns only the access token for that one leased job. The worker
uses Git askpass for checkout and keeps the credential out of the clone URL.

## Required isolation at deployment

The container image is not, by itself, a complete sandbox. Run it with:
- no inbound ports or public ingress;
- a read-only root filesystem where supported, with a small bounded writable
  temporary directory;
- CPU, memory, process-count, disk and wall-clock limits;
- no host mounts, Docker socket, cloud metadata access or database network path;
- outbound network access restricted to the API, configured GitHub/GitLab
  origins and scanner services/rule registries required by the selected tools;
- a dedicated service identity and rotated worker API credential.

Do not run untrusted repository code. A future build/test-analysis feature must
use a separate, stronger sandbox and an explicit approval model.

## Result handling

Only normalized fields are accepted by the API: tool, stable external finding
identifier, title, description, severity and relative file path. Gitleaks runs
with full redaction, and the worker deliberately discards secret/match values.
Raw scanner output is not uploaded or persisted.

A queued scan is not a successful scan. Suspended GitHub installations,
disconnected repositories, archived projects and inactive GitLab connections
are excluded from new claims. The job becomes completed only after all three
tools return parseable reports and the API accepts the results. If a tool
fails, the job is marked failed and no successful result is implied.

## Lease renewal and failure recovery

A claimed scan starts with a 15-minute lease and receives a unique UUID attempt token generated atomically with the claim. The worker carries this token on heartbeat, failure and result submission. Renewal is accepted only while the job is still running, the lease has not expired, and the tenant, worker ID and attempt token all match. Failure and completion invalidate the token, including during retry backoff, so an old process cannot act on a later attempt. If the API confirms that the lease is no
longer owned by this worker, or a heartbeat request cannot be confirmed, the
worker aborts its active scanner subprocess and does not submit results.

When checkout or worker execution fails, the worker submits one of a small
allowlist of error codes; raw exception text, repository contents and tokens
are not sent as failure metadata. Checkout/preflight failures are reported as
`checkout_failed`, repository file-count or checked-out-size violations as
`resource_limit_exceeded`, and other failures as `scanner_execution_failed`.
The classification is deliberately based on safe internal error categories and
never forwards repository-controlled error text. The first two reported
failures schedule bounded retries (30 seconds, then 60 seconds). The third
failed attempt is terminal. A hard worker crash is recovered by the existing lease-expiry
reclaimer, which can claim an expired job while attempts remain.

A failure-report response means the report was accepted, not necessarily that
the job is terminal: attempts one and two are scheduled for retry. Stale
workers cannot renew, fail or complete a job after its token is invalidated, its
lease expires, or the job is reclaimed by another worker.

## Beta gate

Before enabling this worker for external testers, build and run it against
dedicated GitHub and GitLab fixture repositories containing known safe SAST,
dependency and secret-detection test cases. Verify false-positive handling,
output limits, resource limits, lease expiry/retry behavior, token redaction,
provider-origin enforcement and tenant isolation. Do not connect customer
repositories until this acceptance is complete.


## Subprocess environment isolation

The worker builds a separate allowlisted environment for each child process. Git checkout receives only the one-job repository credential through `GIT_ASKPASS`; Semgrep, OSV-Scanner and Gitleaks receive runtime essentials such as `PATH` and locale but never the worker API token, repository access token, Git askpass path, provider OAuth secrets, database URL or cloud credentials. Child processes receive a per-job empty `HOME` and bounded job temp directory rather than the worker home or host temp paths. Git system/global configuration is disabled. Regression tests cover both environment builders. This is defense in depth only: scanner processes still require the per-scan sandbox and network/resource restrictions described above.
