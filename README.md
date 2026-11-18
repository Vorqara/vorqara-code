# Vorqara Code

**Application Security and DevSecOps Platform** by Vorqara Technologies.

## Repository structure

```
vorqara-code/
├── apps/
│   ├── web/            Next.js + TypeScript frontend (enterprise SaaS interface)
│   └── api/            NestJS + TypeScript API (independently deployable)
├── workers/
│   └── scanner/        Isolated scanner worker container (Semgrep, OSV-Scanner, Gitleaks)
├── packages/
│   └── shared/         Shared TypeScript types and utilities
├── infrastructure/     Dockerfiles and deployment configuration
├── migrations/         Portable PostgreSQL migrations (plain SQL)
├── .env.example        Environment template (placeholders only)
└── README.md
```

## Planned capabilities

- GitHub repository integration
- Static Application Security Testing (SAST) via Semgrep
- Software Composition Analysis (SCA) via OSV-Scanner
- Secrets detection via Gitleaks
- Central vulnerability management and risk prioritisation
- Vulnerability lifecycle and remediation tracking
- Security reporting and audit trails
- Configurable security policies and release gates
- AI-assisted explanations and remediation recommendations (advisory only)

## Development principles

- Secure-by-design architecture with PostgreSQL Row Level Security for tenant isolation
- Role-based access control and full audit logging
- Encrypted token storage, least-privilege permissions
- Human-approved remediation; AI never modifies repositories or executes commands
- Independent, portable infrastructure — no dependency on proprietary managed runtimes
- No fabricated security findings or scan results; empty states until real data exists

## Getting started

```bash
npm install
cp .env.example .env   # fill in real values; never commit .env
npm run build
```

## Ownership

Vorqara Technologies — https://vorqara.com
