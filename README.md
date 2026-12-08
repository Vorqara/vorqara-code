# Vorqara Code

**Application Security and DevSecOps Platform** by Vorqara Technologies.

Vorqara Code is a SaaS-first application security platform for individual
developers, engineering teams, application security and DevSecOps teams, and
financial institutions. Personal, team and client workspaces are designed to
remain strictly isolated.

## Current implementation status

The active feature branch contains the secure SaaS foundation and the first
scanning vertical slice:

- Email OTP authentication, rotating opaque HttpOnly sessions and session-bound workspaces.
- PostgreSQL RLS, tenant-consistent foreign keys and membership-validated transaction boundaries.
- GitHub App onboarding, tenant-scoped repository inventory and read-only permission enforcement.
- GitLab OAuth PKCE onboarding, encrypted token storage/refresh rotation and tenant-scoped project inventory.
- Provider-neutral scan admission and worker checkout for GitHub and GitLab projects.
- One-time, expiring GitHub setup callback state.
- Signed GitHub installation lifecycle webhooks with raw-body HMAC verification, delivery replay protection and disconnect handling.
- Durable tenant-owned scan queue, atomic worker claims, expiring leases and queue admission limits.
- Authenticated internal worker API; GitHub installation tokens are minted just in time and never stored.
- Dedicated unprivileged scanner container with pinned Semgrep, OSV-Scanner and Gitleaks binaries.
- Semgrep default rules plus version-controlled Vorqara rules; repository-supplied scanner suppression files are not trusted.
- Repository checkout without credentials in clone URLs, symlink removal and source size limits.
- Normalized finding persistence, numeric CVSS severity mapping, secret-value redaction and finding triage.
- Workspace scan history, findings UI and automatic scan activity refresh.
- CI checks for typechecking, production builds, authentication/webhook tests, PostgreSQL migrations, tenant isolation, scanner image construction and controlled scanner fixtures.

**Beta readiness:** the product is not yet ready for external customer repositories.
The current feature branch includes GitLab scan admission/checkout and canonical
finding identity/lifecycle code, but these paths still require real staging
acceptance. The latest branch head must pass CI after the final consolidation
changes. GitLab webhook lifecycle, runtime CPU/memory/disk/process/egress limits,
lease/retry recovery, monitoring, backup/restore and independent security review
remain release gates. GitHub App OAuth actor-to-installation binding also requires
live staging verification. Do not treat a successful frontend deployment as
proof that the API, database or scanner worker is production-ready.

## Product roadmap

1. Secure SaaS core, authentication and workspace boundaries.
2. GitHub App onboarding, repository inventory and signed lifecycle webhooks.
3. Durable scan queue and isolated worker execution.
4. Semgrep SAST, OSV-Scanner SCA and Gitleaks secret detection.
5. Normalized findings, scan history, triage and reporting.
6. GitHub and GitLab integrations in the initial product scope, with secure provider onboarding.
7. Evidence-grounded AI Security Intelligence and human-approved Patch Assistant.
8. Configurable policy gates, CI/CD and PR feedback, reporting, governance, team administration and enterprise controls.
9. DAST, IaC, container scanning, deeper IDE/ticketing integrations and self-hosted deployment as expansion capabilities.

See [Product Scope and Delivery Plan](docs/PRODUCT_SCOPE.md) for the complete MVP requirements and release gates.

## Repository structure

```
vorqara-code/
├── apps/
│   ├── web/            Next.js + TypeScript frontend
│   └── api/            NestJS + TypeScript API
├── workers/
│   └── scanner/        Isolated scanner worker
├── packages/
│   └── shared/         Shared TypeScript types
├── infrastructure/     Dockerfiles and deployment configuration
├── migrations/         Portable PostgreSQL migrations
├── tests/              Controlled scanner fixtures
├── docs/               Product, architecture and operations guides
└── .env.example        Environment template with placeholders only
```

## Development

Requirements: Node.js 22+, npm and PostgreSQL 16+.

```bash
npm ci
# Copy .env.example to .env and configure local-only credentials.
npm run typecheck
npm run build
npm run test:auth
npm run test:migrations
bash tests/scanner-fixtures/run-scanner-fixtures.sh
```

Never commit `.env`, GitHub App private keys, session secrets, webhook secrets,
email API keys, database credentials or scanner worker tokens.

## GitHub App and scanner operations

- [GitHub App setup](docs/GITHUB_APP_SETUP.md)
- [Deployment and URL configuration](docs/DEPLOYMENT.md)
- [Scanner worker operations](docs/SCANNER_WORKER.md)
- [Database migration sequence](migrations/README.md)

Do not connect customer repositories until all beta acceptance and security
gates have passed.

## Security principles

- PostgreSQL RLS and transaction-local tenant context.
- Membership validation at the database boundary.
- Least-privilege GitHub App permissions and ephemeral installation tokens.
- No arbitrary command execution from API requests or AI output.
- No repository build/test scripts executed by the scanner worker.
- No source-code writes without explicit human approval.
- Secret values and raw scanner reports are not persisted.
- No fabricated findings or scan results; empty states until real scan data exists.

## Ownership

Vorqara Technologies — https://vorqara.com
