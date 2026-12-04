# Vorqara Code — Foundation Audit

Audit date: 2026-12-04
Audited ref: `main` at `1eddec3e2f100abcfce1c267e92d80da4f7cc815`

## Executive summary

The repository contains a useful, deliberately small monorepo foundation. It is **not yet a functioning application-security platform**. The web app is a status/capability landing page, the API exposes a database-backed health endpoint, and the scanner worker currently validates configuration and exits. The README's planned capabilities should not be represented as implemented product functionality.

## Confirmed foundation

- npm workspaces for the Next.js web app, NestJS API, shared package and scanner worker.
- PostgreSQL core schema and initial row-level security policies.
- Tenant-scoped records for tenants, users, repositories, scans, findings and audit log.
- Separate Dockerfiles for web, API and scanner worker.
- Environment template with placeholders rather than real credentials.
- Approved product branding assets.
- A database health check and a transaction helper that sets `app.current_tenant_id` locally.

## Current implementation boundary

### Web
- Single home page with capability descriptions.
- Calls `/api/health` and reports API/database status.
- Vulnerability area is an honest empty state.
- No authentication, organisation onboarding, repository screens, scan workflows, finding triage, policies or AI workflows are implemented in the inspected tree.

### API
- NestJS bootstrap, configuration module and database module.
- Health endpoint at `GET /api/health`.
- PostgreSQL connection pool and `withTenant` transaction helper.
- No inspected controllers/services for authentication, organisation management, Git provider integration, scan orchestration, findings, policy evaluation, AI or audit-event workflows.

### Scanner worker
- Reads scanner API URL and token from environment.
- Imports the configured tool list and logs configuration.
- Explicitly states that job polling and tool execution are not implemented.
- Scanner Dockerfile currently contains comments describing future tool installation; it does not install Semgrep, OSV-Scanner or Gitleaks yet.

### Database
- One initial SQL migration exists.
- RLS is enabled on the initial tenant-scoped tables.
- The API's tenant transaction helper is present, but no authenticated request pipeline currently derives and binds a trusted tenant identity.
- The initial migration needs a security review before real tenant data is introduced. In particular, review INSERT/WITH CHECK policies for tenants and users, role membership/privileges for `vorqara_app`, table-owner/BYPASSRLS behaviour, tenant bootstrap, and whether globally unique user email matches the intended account model.
- Add automated tests proving cross-tenant reads and writes are denied, including pooled-connection transaction reset behaviour.

## Delivery and verification gaps

- No GitHub Actions workflow is present in the inspected repository tree.
- No automated test files or test scripts are present in the inspected tree.
- No pull requests were returned by the repository PR listing.
- No GitHub Actions workflow runs were returned.
- The prior README checklist says the migration and containers still need verification in a target deployment environment.
- A GitHub connector read/write operation does not execute local Docker builds or prove a build passes. CI is needed to produce repeatable execution evidence.

## Recommended implementation sequence

1. Establish CI for install, typecheck and production builds.
2. Review and test the database/RLS model; fix policy and role/bootstrap gaps before adding customer data.
3. Implement authentication, session handling, organisation membership and RBAC. Tenant identity must come from a verified session/token, never a caller-controlled tenant header or request body.
4. Implement GitHub App installation and repository onboarding with least-privilege scopes and encrypted installation credentials.
5. Implement scan job lifecycle and isolated scanner execution; install and pin scanner tool versions, apply time/resource limits, and treat repository content as untrusted input.
6. Normalise scan outputs into findings with stable deduplication, provenance, severity, lifecycle and audit history.
7. Add policy evaluation and release-gate integrations.
8. Add AI security intelligence as an advisory layer over verified findings. AI must not silently modify repositories, execute arbitrary commands, or auto-merge patches.
9. Add GitLab, reporting, operational monitoring, backup/restore and security acceptance tests.
10. Deploy to staging only after the above gates; production follows successful end-to-end and tenant-isolation tests.

## Product truthfulness

Until real scanners execute and persist their outputs, show empty states rather than sample findings or invented security scores. Clearly label any future demonstration data as simulated. Do not advertise roadmap integrations or AI remediation as available until implemented and tested.
