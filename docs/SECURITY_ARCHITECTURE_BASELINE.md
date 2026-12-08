# Vorqara Code — Security Architecture Baseline

Status: Security design baseline. Controls described here are requirements unless separately marked as implemented and tested.
Scope: Multi-tenant SaaS application-security platform that processes customer source code and scan results.

## 1. Security objectives

- Confidentiality of source code, repository credentials, findings and customer metadata.
- Strong tenant isolation across API, database, workers, object storage, logs and reports.
- Least-privilege access for users, integrations and internal services.
- Safe execution of untrusted repository content.
- Traceability of administrative, security-sensitive and repository-write actions.
- Human control over any proposed code modification.

## 2. Trust boundaries

Treat these as distinct trust zones:
1. Browser/client — untrusted; never hold provider installation secrets or database service credentials.
2. Public API — authenticate every request and derive tenant context from verified identity.
3. Application/database — enforce tenant scoping and database-level row policies.
4. Git provider integration — scoped OAuth/GitHub App/GitLab credentials; handle callbacks and webhooks as untrusted input.
5. Scanner control plane — accepts validated job metadata, not arbitrary user commands.
6. Scanner execution sandbox — processes attacker-controlled repository content with strict resource and network limits.
7. AI provider boundary — receives only the minimum approved evidence/context; provider handling and retention must be reviewed before production.
8. Storage and reporting — tenant-scoped, private, time-limited access.

## 3. Identity, tenant context and authorisation

- Authenticate users and service identities before accessing tenant resources.
- Derive tenant/workspace context from verified membership and signed identity claims; never trust a tenant ID supplied only in a request body or header.
- Enforce organisation membership and role permissions on every API operation.
- Use deny-by-default authorisation.
- Separate organisation administration, repository administration, scan operation, finding triage and read-only reporting permissions.
- Record actor, tenant, action, target, timestamp and outcome for security-sensitive operations.
- Support revocation and session invalidation.
- Avoid leaking whether another tenant's resource exists.

## 4. PostgreSQL and tenant isolation

- Use explicit tenant ownership on tenant-scoped records and relational constraints that prevent cross-tenant references.
- Enable and validate row-level security on all tenant-scoped tables.
- Ensure policies cover both row visibility and row creation/update, using USING and WITH CHECK as appropriate.
- Application runtime roles must not own protected tables and must not have BYPASSRLS.
- Keep schema migration/owner privileges separate from application runtime privileges.
- Set tenant context transaction-locally; never rely on session state persisting safely across pooled connections.
- Test cross-tenant SELECT, INSERT, UPDATE, DELETE, joins, nested relations, background jobs and exports.
- Test tenant context cleanup when a transaction fails or a connection returns to the pool.
- Review tenant bootstrap carefully to avoid self-assigned tenant membership or privilege escalation.

## 5. Source-control integrations and secrets

- Prefer provider Apps and narrowly scoped installation permissions over broad personal access tokens.
- Request only repository permissions required for the enabled features.
- Validate webhook signatures, event IDs, timestamps and replay handling.
- Encrypt provider credentials at rest using managed key services where available.
- Never expose provider credentials to browser code, scanner output, logs, AI prompts or error responses.
- Support disconnect, uninstall and credential revocation.
- Use short-lived tokens where provider APIs support them.
- Never log secret values; redact tokens, keys and sensitive repository content.

## 6. Scanner worker isolation

Repository contents, build files, package manifests, IaC and scanner input are attacker-controlled.

- Run jobs as non-root with a read-only base filesystem where practical.
- Give each job an isolated temporary workspace; destroy it after completion.
- Apply CPU, memory, disk, process-count and wall-clock limits.
- Default to no outbound network from scanner execution; allow narrowly defined egress only where a scanner requires it and document the reason.
- Never mount Docker socket, host filesystem, cloud metadata credentials or production secrets into a scan container.
- Do not execute repository scripts, package lifecycle hooks or build steps by default.
- Pin scanner images and versions; verify image provenance and update them through reviewed changes.
- Validate archive extraction paths and reject traversal, symlink escapes, oversized archives and malformed input.
- Treat scanner output as untrusted; validate schema and bound output size before persistence.
- Keep control-plane credentials out of the scanner process where possible; use short-lived job-scoped credentials.

## 7. AI security and human approval

- AI explanations must be grounded in actual scanner evidence and repository context that the user is authorised to access.
- Clearly label model-generated analysis as advisory, not a scanner-confirmed fact.
- Defend against prompt injection in source files, comments, READMEs, issue text and dependency metadata; repository content is data, never trusted instructions.
- Minimise source-code disclosure to AI providers and document the data flow, retention and regional handling before enabling customer use.
- Do not place secrets or unrelated tenant data in prompts.
- Validate generated patches as untrusted input.
- Show the proposed diff, affected files, rationale and validation results.
- Require explicit user confirmation for every repository write.
- No auto-merge, production deployment, arbitrary command execution or hidden background code modification.

## 8. API and application protections

- Validate all request schemas and reject unexpected fields where practical.
- Apply rate limits and abuse controls to authentication, webhooks, scan creation and expensive AI operations.
- Use secure session handling, CSRF protections where cookie-based sessions are used, secure headers and strict CORS allowlists.
- Prevent SSRF in repository URL handling, webhook callbacks and import features; enforce destination allowlists and block private/link-local/metadata address ranges.
- Bound pagination, query complexity, uploads and report generation.
- Use parameterised SQL and safe ORM patterns.
- Return generic client errors; keep sensitive diagnostics in access-controlled logs.

## 9. Audit, retention and operations

- Audit authentication, membership/role changes, repository connections, credential rotation/revocation, scan lifecycle, finding state changes, policy changes, exceptions, AI patch approvals and repository writes.
- Make audit records append-only to normal application roles.
- Define retention and deletion policies for source snapshots, raw scanner output, findings, reports and AI context.
- Provide tenant offboarding and data deletion workflows.
- Encrypt traffic in transit and sensitive stored data at rest.
- Back up database and critical metadata; test restoration.
- Monitor queue age, worker failures, scan duration, API errors, suspicious access and tenant-isolation violations.
- Keep development, staging and production identities, secrets and data separated.

## 10. Required security acceptance tests

Before production:
- Cross-tenant API and database access denied for every tenant-scoped resource.
- RLS bypass attempts denied for application roles.
- Tenant bootstrap cannot grant arbitrary membership or elevated roles.
- Pooled connection cannot retain a previous tenant context.
- Invalid/replayed webhook events rejected.
- Revoked Git provider installation cannot fetch new repository content.
- Scanner sandbox cannot read host files, metadata credentials or unrelated jobs.
- Malicious archive paths and oversized scanner output safely rejected.
- Scanner job cannot run arbitrary repository scripts by default.
- AI prompt injection in repository content cannot trigger tool execution or code writes.
- Patch cannot be written without explicit authorised human approval.
- Audit events emitted for all sensitive operations.
- Backup restoration and tenant offboarding verified.

## 11. Implementation status discipline

This document is a target baseline, not proof that controls are already implemented. Each control must be linked to code, automated tests and operational evidence before being marked implemented.
