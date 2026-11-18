# Deployment

All services are independently deployable containers built from this repository.

## Services

| Service         | Build context | Dockerfile                              | Port | Notes                                      |
| --------------- | ------------- | --------------------------------------- | ---- | ------------------------------------------ |
| Web frontend    | repo root     | `infrastructure/docker/web.Dockerfile`  | 3000 | Next.js standalone output                  |
| API             | repo root     | `infrastructure/docker/api.Dockerfile`  | 4000 | NestJS, requires `DATABASE_URL`            |
| Scanner worker  | repo root     | `infrastructure/docker/scanner-worker.Dockerfile` | —    | Outbound-only; runs as non-root `scanner` user |

## Build examples

```bash
# API
docker build -f infrastructure/docker/api.Dockerfile -t vorqara/api .

# Web
docker build -f infrastructure/docker/web.Dockerfile -t vorqara/web .

# Scanner worker
docker build -f infrastructure/docker/scanner-worker.Dockerfile -t vorqara/scanner-worker .
```

## Configuration

All configuration is environment-based (see `.env.example` at the repository root).
Never bake real credentials into images. Provide secrets through your platform's
secret manager (Docker secrets, Kubernetes secrets, etc.).

## Database

PostgreSQL migrations live in `migrations/` as portable plain SQL files and run in
lexicographic order. Apply them with any PostgreSQL client or migration runner
(they do not depend on any proprietary runtime).

Row Level Security policies in the migrations enforce tenant isolation at the
database level: every tenant-scoped table checks
`current_setting('app.current_tenant_id', true)` against the row's `tenant_id`,
and the API sets that setting per transaction.

## Security notes

- The scanner worker requires no inbound ports; it polls the API outbound with a
  provisioned bearer token (`SCANNER_API_TOKEN`).
- Stored integration tokens are encrypted at rest with `TOKEN_ENCRYPTION_KEY`.
- Containers run as non-root users where possible.
