# Finding identity and lifecycle design

## Canonical identity

A canonical finding is scoped by tenant, repository and scanner tool. Its fingerprint is SHA-256 of the scanner tool plus its normalized external finding identifier. File paths and line numbers are intentionally excluded so line movement does not create a new identity. Scanner adapters must normalize external IDs consistently; if a scanner emits unstable IDs, its adapter must derive a deterministic rule/advisory/secret identity before ingestion. The Semgrep adapter uses rule plus repository-relative path rather than line number. The OSV adapter uses advisory, package and lockfile path. The Gitleaks adapter hashes rule, path and the detected secret transiently to derive an identifier; the raw secret is never persisted in findings or logs. If a Gitleaks result lacks a secret value, its fallback identifier may still depend on the scanner fingerprint/line and is therefore less stable.

## Observation model

`app.findings` remains the per-scan observation history. Each observation links to `app.canonical_findings`. Canonical records hold current lifecycle state and first/last-seen timestamps. This preserves scan evidence while avoiding duplicate product-level findings.

## Lifecycle safety rules

- New canonical finding: create as open.
- Existing open finding observed again: update evidence and last-seen.
- Existing resolved finding observed again: reopen and clear resolved_at; record `finding.reopened_after_rescan` with the scan job, tool and canonical finding IDs.
- Existing triaged, in_progress or false_positive finding observed again: update evidence only; never overwrite manual triage.
- Missing finding: only resolve after a successful, complete result for that scanner and repository. Never resolve after scanner failure or partial execution.
- Every automated state transition must be audited and identify the scan job and scanner.

## Implementation status

Migration 0019 introduces the canonical table and backfills existing observations. Scanner completion now upserts canonical records, links each per-scan observation, serializes reconciliation per repository/tool, reopens resolved findings with an audit event, and resolves missing open findings only after a successful complete tool result. Manual triage and false-positive states are preserved. Workspace findings, triage and AI analysis read the canonical lifecycle state.

CI has passed for the schema foundation. The worker integration changes are awaiting a fresh CI run and still require focused lifecycle tests (new → repeated → missing on complete scan → resolved → reappears; failed scanner must not resolve; manual triage/false-positive must survive). Do not treat the feature as fully accepted until those tests and staging verification pass.
