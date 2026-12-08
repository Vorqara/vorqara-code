# Finding identity and lifecycle design

## Canonical identity

A canonical finding is scoped by tenant, repository and scanner tool. Its fingerprint is SHA-256 of the scanner tool plus its normalized external finding identifier. File paths and line numbers are intentionally excluded so line movement does not create a new identity. Scanner adapters must normalize external IDs consistently; if a scanner emits unstable IDs, its adapter must derive a deterministic rule/advisory/secret identity before ingestion.

## Observation model

`app.findings` remains the per-scan observation history. Each observation links to `app.canonical_findings`. Canonical records hold current lifecycle state and first/last-seen timestamps. This preserves scan evidence while avoiding duplicate product-level findings.

## Lifecycle safety rules

- New canonical finding: create as open.
- Existing open finding observed again: update evidence and last-seen.
- Existing resolved finding observed again: reopen and clear resolved_at, with an audit event.
- Existing triaged, in_progress or false_positive finding observed again: update evidence only; never overwrite manual triage.
- Missing finding: only resolve after a successful, complete result for that scanner and repository. Never resolve after scanner failure or partial execution.
- Every automated state transition must be audited and identify the scan job and scanner.

## Migration status

Migration 0019 introduces the canonical table and backfills existing observations. Worker ingestion must be updated in a subsequent change before the canonical lifecycle is considered operational. Do not mark this feature complete until migration CI, worker tests, tenant-isolation tests and lifecycle tests pass.
