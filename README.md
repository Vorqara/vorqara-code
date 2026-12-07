# Vorqara Code

**Application Security and DevSecOps Platform** by Vorqara Technologies.

Vorqara Code is a SaaS-first product for individual developers, engineering teams,
application security teams, DevSecOps teams and financial institutions. It is
designed to keep personal, team and client workspaces strictly isolated.

## Current implementation status

The current feature branch contains a working foundation and the first GitHub
onboarding vertical slice:

- Email OTP authentication with opaque, rotating HttpOnly sessions.
- Personal workspace provisioning and session-bound workspace selection.
- Tenant isolation with PostgreSQL Row Level Security and membership-validated
  transaction boundaries.
- GitHub App installation URL and callback flow, gated to workspace owners/admins.
- Tenant-scoped GitHub installation and repository metadata inventory.
- Workspace dashboard showing imported repositories.
- CI coverage for TypeScript/builds, authentication, PostgreSQL migrations and
  tenant isolation.

**Important:** SAST, SCA, secrets scanning, scan queues, findings triage, AI
security intelligence, and AI patch proposals are not yet implemented as an
end-to-end customer workflow. Do not represent this repository as a complete
scanning product until those capabilities have been built and verified against
controlled test repositories.

## Product roadmap

1. Secure SaaS core and workspace boundaries.
2. GitHub App integration, repository inventory and lifecycle webhooks.
3. Durable scan queue and isolated worker execution.
4. Semgrep SAST, OSV-Scanner SCA and Gitleaks secret detection.
5. Normalised findings, history, triage and reports.
6. Evidence-grounded AI explanations and remediation recommendations.
7. Human-approved patch proposals and validation.
8. Team administration, policies, billing and enterprise controls.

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
├── docs/               Product, architecture and operations guides
└── .env.example        Environment template with placeholders only
```

## Development

Requirements: Node.js 22+, npm, PostgreSQL 16+.

```bash
npm ci
# Copy .env.example to .env and configure local-only credentials.
npm run typecheck
npm run build
npm run test:auth
npm run test:migrations
```

Never commit `.env`, GitHub App private keys, session secrets, email API keys,
database credentials or scanner worker tokens.

## GitHub App

See [docs/GITHUB_APP_SETUP.md](docs/GITHUB_APP_SETUP.md) for the required GitHub
App settings and server-side configuration. Do not connect customer repositories
until the remaining webhook, callback security review and scanning milestones
have passed.

## Security principles

- PostgreSQL RLS and transaction-local tenant context.
- Membership validation at the database boundary.
- Least-privilege GitHub App permissions and ephemeral installation tokens.
- No arbitrary command execution from API requests or AI output.
- No source-code writes without explicit human approval.
- No fabricated findings or scan results; empty states until real scan data exists.

## Ownership

Vorqara Technologies — https://vorqara.com
