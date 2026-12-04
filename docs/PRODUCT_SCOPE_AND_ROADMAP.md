# Vorqara Code — Product Scope and Delivery Plan

Status: Product definition and engineering plan; roadmap capabilities are not claims of implementation.
Product: Vorqara Code
Company: Vorqara Technologies
Tagline: Security and infrastructure, connected.
Initial delivery model: SaaS-first
Initial source-control integrations: GitHub, followed by GitLab

## 1. Product purpose

Vorqara Code is an application-security and DevSecOps platform that helps engineering organisations discover, understand, prioritise and remediate security weaknesses across source code, dependencies, exposed secrets, infrastructure-as-code and container images.

The product must combine deterministic scanning with contextual security intelligence and developer workflows. It must not be reduced to a dashboard or an AI chatbot layered over scanner output.

## 2. Target users

- Application developers and engineering teams.
- Application security and product security teams.
- DevSecOps and platform engineering teams.
- Security leaders who need organisation-wide visibility.
- Growing businesses, fintechs, financial institutions and managed service providers.

## 3. Product capability map

### Repository and organisation management
- Organisation and workspace onboarding.
- GitHub App installation and repository selection.
- GitLab integration in a later delivery phase.
- Repository metadata, default branch and integration health.
- Role-based access and auditable administration.

### Security analysis
- SAST: source-code weakness detection, initially using Semgrep.
- SCA: open-source dependency and known-vulnerability analysis, initially using OSV-Scanner.
- Secrets detection: initially using Gitleaks.
- IaC scanning: add a suitable dedicated engine after the first three scanners are reliable.
- Container image scanning: add a suitable engine after the first three scanners are reliable.
- Normalised findings with scanner provenance, affected component/file, location, severity, evidence and lifecycle.

### Finding lifecycle
- Finding deduplication and stable identity.
- Triage, assignment, status and comments.
- Suppression/false-positive workflow with reason, actor and audit history.
- Re-scan and resolution verification.
- Risk prioritisation that considers severity, exploitability, exposure and context where reliable evidence exists.
- Reports and trend views based only on actual scan data.

### AI Security Intelligence
- Explain findings and security concepts in developer-friendly language.
- Explain likely impact and relevant context without inventing exploitability.
- Recommend remediation steps with references to the finding evidence.
- Summarise changes in scan results.
- Support security policy questions and remediation planning.

### AI Patch Assistant
- Propose minimal, reviewable patches.
- Show exact proposed diff and rationale.
- Run appropriate validation and re-scans before suggesting acceptance.
- Require explicit human approval before any repository write.
- Never auto-merge, silently commit, deploy, or alter production code.
- Never run arbitrary shell commands suggested by model output.

### Security policies and delivery gates
- Versioned organisation/repository policy.
- Configurable advisory and blocking modes.
- Baseline-aware gates to avoid blocking teams on inherited backlog.
- Explainable gate decisions and time-bound, auditable exceptions.
- Initial policy defaults should be conservative and configurable, not hard-coded as universal compliance rules.

### Reporting and governance
- Executive and engineering reports.
- Audit history for administrative and security-sensitive actions.
- Exportable findings and scan history.
- Access reviews and integration lifecycle visibility.

## 4. Initial scanner strategy

Use established scanners rather than building proprietary detection engines from scratch:

1. Semgrep for SAST.
2. OSV-Scanner for dependency vulnerability analysis.
3. Gitleaks for secret detection.

Pin scanner versions, record tool/version/configuration for every scan, preserve raw output for controlled debugging, and normalise results into a stable internal schema. Scanner execution must occur in isolated workers with bounded CPU, memory, disk, runtime and network access.

Do not claim a scanner is integrated until the worker can execute it against a controlled test repository, parse its output, persist findings and pass security tests.

## 5. Delivery phases and acceptance criteria

### Phase 0 — Foundation hardening
- Reproducible workspace install, typecheck, build and tests in CI.
- Database migration review and repeatable migration execution.
- Tenant isolation tests for reads and writes.
- Authentication/session design and RBAC model.
- Secrets and dependency hygiene.
- Container build verification.

Exit criteria: CI is green; database and tenant boundary tests pass; no unresolved critical foundation security issue.

### Phase 1 — Secure SaaS core
- Authentication and organisation/workspace membership.
- RBAC and tenant-scoped API.
- Audit events for sensitive operations.
- Secure GitHub App installation lifecycle and repository onboarding.
- Repository connection health and revoke/uninstall handling.

Exit criteria: users can securely onboard a repository; access is tenant-scoped; tokens are encrypted and revocable; tests cover permission boundaries.

### Phase 2 — Scanner execution and findings
- Durable scan job lifecycle and queue semantics.
- Isolated scanner worker execution.
- Semgrep, OSV-Scanner and Gitleaks integration.
- Output normalisation, deduplication and finding persistence.
- Scan history, finding detail and triage UI.

Exit criteria: a controlled GitHub repository can be scanned end-to-end; results are reproducible, traceable and tenant-isolated; malicious repository input cannot escape the worker boundary.

### Phase 3 — Security intelligence and remediation
- Evidence-grounded AI explanations and prioritisation assistance.
- Remediation recommendations.
- Human-approved patch proposal and diff review.
- Validation and re-scan before patch acceptance.

Exit criteria: AI output is clearly distinguished from scanner evidence; repository writes require explicit human approval; model output cannot execute arbitrary commands.

### Phase 4 — Policies, reporting and GitLab
- Policy management and explainable CI gates.
- Baseline-aware enforcement and auditable exceptions.
- Reporting and export.
- GitLab integration.
- Operational monitoring, retention controls and recovery testing.

Exit criteria: policy outcomes are testable and auditable; GitLab integration has equivalent permission and isolation controls; operational runbooks exist.

## 6. Non-goals for the initial release

- Replacing every specialist security scanner.
- Autonomous code changes or auto-merging.
- Arbitrary command execution against customer repositories or infrastructure.
- Claiming compliance certification merely because scans are available.
- Treating AI-generated risk scores as authoritative evidence.
- Deploying to production before tenant isolation, scanner sandboxing and recovery controls are verified.

## 7. Product truthfulness

All dashboards, reports and marketing must distinguish:
- Implemented and tested capabilities.
- Implemented but not yet production-validated capabilities.
- Planned roadmap capabilities.
- Simulated demonstration data.

No invented findings, scan counts, security scores, customers, or successful integrations.
