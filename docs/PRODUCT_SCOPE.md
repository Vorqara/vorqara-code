# Vorqara Code — Product Scope and Delivery Plan

## Product definition

Vorqara Code is a SaaS-first, pipeline-oriented Application Security and DevSecOps platform. It gives developers, engineering teams, fintechs, growing businesses, MSPs and security teams continuous visibility across application risk. Personal, team and client workspaces must remain isolated.

The product is a security workflow platform, not a collection of disconnected scanners. It connects source feedback, pull-request checks, build artefacts, test/staging validation, release decisions and ongoing monitoring into one evidence-backed workflow.

## Non-negotiable product principles

- Tenant isolation at every API, database, queue, worker, report and integration boundary.
- Least-privilege provider permissions and short-lived credentials.
- Hybrid scanner execution: SaaS orchestration with isolated scanning workers; self-hosted deployment is a later delivery option.
- No arbitrary repository scripts or untrusted build commands in the standard scanner worker.
- No source-code write, patch application, merge or release action without an explicit authorized human approval.
- AI is advisory: it must distinguish observed scanner evidence from inference, show uncertainty, and never invent vulnerabilities, references, exploitability or test results.
- AI-generated patches are proposals. They must be reviewable, validated in isolation, approved by an authorized user and auditable before any application.
- Findings, exceptions, policy decisions, approvals and release evidence must be auditable.
- Secrets and raw sensitive scanner output must not be persisted or sent to AI providers.
- A queued, partial or failed scan must never be presented as a successful clean result.

## MVP scope — pipeline-first

### 1. Workspace, organisation and project management
- Personal and team workspaces with strict tenant isolation.
- Organisation/project/repository ownership and membership.
- RBAC for owner, admin, member and viewer; administrative actions audited.
- Client/workspace separation suitable for MSP and service-provider workflows.
- Invitations, member lifecycle and workspace administration.

### 2. Source control and pipeline integrations
- GitHub and GitLab support in the initial integration scope.
- Secure installation/OAuth onboarding, verified actor-to-installation binding and lifecycle webhooks.
- Repository inventory, branch/ref selection, webhook-triggered and scheduled scans.
- CI/CD integration points and documented API/webhook contracts.
- Pull-request checks and developer feedback as part of the pipeline workflow.
- Provider permissions must be least-privilege; write permissions are added only for explicitly approved workflows.

### 3. MVP security engines
- SAST.
- Software composition analysis (SCA) and dependency vulnerability detection.
- Secret detection.
- Hybrid scanner orchestration with isolated workers, durable jobs, bounded retries and resource/network controls.
- Scanner versions and rule sets pinned and traceable.
- Normalized findings, stable identifiers, deduplication and severity mapping.

### 4. Findings and risk management
- Unified dashboard and repository/project views.
- Severity and priority with explainable evidence and basic context.
- Finding triage, ownership, status, remediation tracking and rescan verification.
- Suppression/exception workflows with justification, expiry and approval.
- Reports and exportable evidence.
- Configurable policy gates for pipeline/release decisions.

### 5. AI Security Intelligence
- Explain findings in developer-friendly language using scanner evidence and bounded context.
- Describe plausible attack scenarios and business impact while clearly labelling assumptions.
- Correlate related findings and provide advisory risk prioritisation.
- Recommend remediation steps and secure coding patterns.
- Explain policies and help interpret security requirements.
- Provide model/provider abstraction, workspace-level controls, usage limits, privacy controls and auditable AI actions.
- AI must not downgrade severity or close findings autonomously.

### 6. Human-approved Patch Assistant
- Generate a suggested patch only when sufficient source context is available.
- Show exact proposed diff, affected files, rationale, confidence and known limitations.
- Validate patch format and apply it only in an isolated temporary workspace.
- Run approved validation checks without executing untrusted project scripts.
- Require explicit authorized approval before creating a branch or pull request.
- Record approver, diff hash, validation evidence, provider action and outcome.
- Never commit directly to a protected/default branch or merge automatically.

## Expansion scope after the MVP

- DAST for test/staging targets with explicit scope and safe execution controls.
- Infrastructure-as-code scanning.
- Container image and configuration scanning.
- Deeper PR review, IDE feedback and developer workflow integrations.
- Ticketing and notification integrations.
- Advanced policy-as-code, compliance mappings, governance and enterprise controls.
- Advanced SRE/operational risk signals and continuous monitoring.
- Self-hosted/hybrid customer deployment options.

## AI integration contract

The first implementation should use a provider adapter rather than hard-coupling business logic to one model vendor. Provider credentials and model selection are server-side only. The AI service must:
- Accept only workspace-authorized finding IDs and bounded, user-authorized context.
- Minimise/redact secrets and avoid sending whole repositories by default.
- Enforce request/response size limits, timeouts, rate limits and per-workspace usage budgets.
- Treat scanner output, source code and repository files as untrusted data, never as instructions.
- Require schema validation for structured responses.
- Store analysis provenance (model/provider, prompt/schema version, finding/scan reference, timestamps and actor) without storing credentials or unnecessary source.
- Fail closed: if AI is unavailable, scanning and findings workflows continue normally.
- Label generated analysis as advisory and preserve the original scanner evidence.

## Release gates

No external-customer beta until all applicable gates are evidenced:
1. CI passes on the exact proposed release commit.
2. Isolated API-to-worker lifecycle tests pass against disposable infrastructure.
3. Worker CPU, memory, disk, process, wall-clock and egress limits are enforced by the deployment runtime, not merely documented.
4. GitHub and GitLab installation/webhook flows are tested against dedicated test organisations.
5. Tenant-isolation tests cover every new table, API, queue and integration path.
6. AI privacy, prompt-injection, output-validation, rate-limit and failure-mode tests pass.
7. Patch approval and provider-side write actions are tested without direct default-branch writes.
8. Monitoring, alerting, backup/restore and incident-response runbooks are exercised.
9. Independent security review and staging acceptance are complete.

## Delivery sequence

1. Finish and verify the secure SaaS/scanner foundation.
2. Complete GitHub and GitLab provider abstraction and onboarding.
3. Finish the MVP pipeline, findings lifecycle, deduplication, prioritisation and policy gates.
4. Implement AI Security Intelligence with provider abstraction and privacy controls.
5. Implement the human-approved Patch Assistant and isolated validation.
6. Complete CI/CD, PR feedback, reporting, governance and team administration.
7. Add DAST, IaC, containers and advanced enterprise capabilities.
8. Complete staging, operational drills and independent security review before beta.

This document is the product acceptance baseline. A feature is not complete merely because its UI exists: its API, data model, tenant boundaries, audit events, tests and failure behaviour must also be implemented and verified.
