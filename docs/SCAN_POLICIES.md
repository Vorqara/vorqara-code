# Scan policy gates

Each workspace can configure one scan policy. Workspace owners and admins can enable or disable the policy, choose the severity threshold that fails a gate, and decide whether scanner execution errors fail the gate.

Severity thresholds are inclusive: selecting `high` blocks critical and high findings. Scanner failures are independently counted. When scanner errors are not configured as blocking, the evaluation is `warning`, not `passed`.

Each completed scan stores an append-only, tenant-isolated evaluation with the policy version reference, blocking finding count, scanner failure count, and evaluation detail. The scan job exposes `policyStatus`: `not_evaluated`, `passed`, `failed`, or `warning`. A scan with no enabled policy is explicitly `not_evaluated`; it is never silently shown as passed.

API:

- `GET /api/scans/policy` — read current workspace policy or safe defaults.
- `PUT /api/scans/policy` — owner/admin update.
- `GET /api/scans/:jobId/policy` — read a scan's recorded evaluation.

The gate is an API-level result at this stage. CI providers must consume the evaluation and fail their pipeline when the status is `failed`; GitHub/GitLab pipeline adapters remain a separate integration step.
