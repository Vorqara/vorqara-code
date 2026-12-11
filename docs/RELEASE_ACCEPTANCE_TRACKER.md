# Vorqara Code — Release Acceptance Tracker

This tracker is the working release gate for the MVP. A feature is complete only when implementation, tenant isolation, auditability, automated tests, and staging/provider verification are evidenced. A UI control or passing compile is not sufficient.

## Core product acceptance

| Capability | Current evidence | Release status | Required completion evidence |
|---|---|---|---|
| Workspace identity, membership and RBAC | Email OTP, workspace selection, owner/admin/member/viewer checks | Implemented; expand test coverage | Invite/member lifecycle, role matrix, cross-tenant negative tests |
| GitHub integration | App onboarding, installation verification, inventory, webhook lifecycle | Implemented; provider verification pending | Dedicated test organisation, install/uninstall/suspend/webhook replay tests |
| GitLab integration | OAuth PKCE, encrypted token storage/rotation, project inventory | Partial | Provider-neutral scan queue, secure checkout, webhook lifecycle, live OAuth test |
| Scanner execution and per-scan isolation | Provider-aware GitHub/GitLab checkout, short-lived repository credentials, pinned scanner tools, subprocess environment allowlisting, per-attempt UUID lease fencing, heartbeat/recovery and pre-checkout file-count check | **Not isolated; external scans blocked.** Current scanners execute in a shared long-lived worker container. The worker image and process allowlisting are defense in depth, not a per-scan security boundary. | Implement disposable per-scan sandbox with no host mounts/socket, isolated filesystem/UID, strict CPU/memory/disk/PID/wall-clock quotas, deny-by-default egress, credential brokering outside scanner process, teardown verification, adversarial cross-job tests and staging acceptance. Follow the staged design in `SCANNER_SANDBOX_IMPLEMENTATION_PLAN.md`. |
| Normalized findings | Scanner-specific normalizers, canonical tenant/repository/tool finding identity, per-scan observations, reopen/resolve reconciliation, triage and audit events | Implemented in code; database/staging acceptance pending | Focused lifecycle database integration tests, cross-provider regression tests and staging verification |
| Rescans | Authenticated GitHub rescan path remains available; provider-neutral scan admission supports GitLab first-run scans. Canonical finding lifecycle now supports stable identity, reopen on reappearance and resolution after successful complete results, with audit events. | Partial | Confirm GitLab rescan UX/API, focused lifecycle database integration tests and end-to-end staging verification |
| Finding exceptions/suppressions | Not evidenced in current implementation | Not implemented | Justification, expiry, approval, audit, policy interaction |
| Scan policies | Workspace severity/error policy and immutable evaluations | Partial | GitHub/GitLab CI status checks, pipeline fail/pass/warning enforcement and tests |
| AI Security Intelligence | Provider-neutral endpoint, redaction, schema validation, saved advisory analyses, rate limiting | Implemented; live provider verification pending | Provider privacy/retention review, prompt-injection tests, budget/usage controls and live model test |
| AI Patch Assistant | Product requirement documented; no end-to-end workflow evidenced | Not implemented | Exact diff proposal, isolated validation, explicit approval, audited branch/PR creation; no direct default-branch writes |
| Reporting/export | Not evidenced as complete | Not implemented | Workspace/repository/scan reports, CSV export, evidence and access-control tests |
| CI/CD developer feedback | Policy data exists; provider pipeline adapters not evidenced | Not implemented | GitHub and GitLab checks/status integration and real pipeline acceptance tests |
| Webhooks and scheduled scans | GitHub webhook lifecycle exists; GitLab webhook and scheduled scan path not evidenced | Partial | Signature verification, replay/dedupe, safe enqueue, scheduled scan policy and tests |
| Operational readiness | CI workflow passes; deployment runtime not selected | Not ready | Observability, alerts, backup/restore, incident runbooks, staging drills and independent security review |

## Critical scanner isolation gate\n\nThe current worker is not per-scan isolated. Do not connect customer repositories or enable external scanning until each scan runs in a disposable security boundary and adversarial tests demonstrate filesystem, process, network, credential and resource isolation. File-count preflight does not enforce aggregate blob bytes before materialization; runtime disk/network/time quotas remain mandatory.\n\n## Agreed initial scanner coverage

- SAST: Semgrep.
- SCA: OSV-Scanner.
- Secret detection: Gitleaks.
- GitHub and GitLab source-control providers.
- SaaS-first isolated scanner workers; self-hosted delivery is a later option.

## Product features to complete before initial beta

1. Finish provider-neutral GitHub/GitLab repository and scan-job model.
2. Finish secure GitLab checkout and worker credential lifecycle.
3. Complete findings deduplication, rescan reconciliation, ownership and exception workflows.
4. Add enforceable GitHub/GitLab pipeline policy checks.
5. Complete AI Security Intelligence controls and provider verification.
6. Implement the human-approved AI Patch Assistant.
7. Implement reporting and exportable evidence.
8. Complete team administration, audit coverage and operational controls.
9. Pass tenant-isolation, security, integration, recovery and staging acceptance.
10. Obtain independent security review and explicit release approval.

## Cloud provider decision

Do not select or configure a production cloud provider yet. After the functional and security acceptance gates are met, compare providers against worker isolation, regional availability/latency for target customers, managed PostgreSQL, queueing, secrets management, object storage, observability, backup/restore, compliance needs, portability and total cost. Present a recommendation and trade-offs for approval before any production setup.

## Deployment and URL configuration gate

Do not configure production domains, DNS, OAuth production callback URLs, production secrets or production database migrations until:
- the release acceptance tracker is substantially complete;
- staging architecture and cloud provider are approved;
- integration test applications and staging secrets are available;
- backup/restore and rollback plans are tested;
- the exact release commit passes CI and staging acceptance.

No merge, production deployment, DNS changes or production migrations are authorized by this tracker.
