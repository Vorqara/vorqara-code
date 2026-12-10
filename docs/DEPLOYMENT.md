# Vorqara Code deployment and URL configuration

This guide describes the deployable service boundaries and required URL wiring. It is not evidence of a completed staging or production deployment. Do not configure production DNS, credentials, OAuth callbacks, database migrations or customer repository access until the release gates in `RELEASE_ACCEPTANCE_TRACKER.md` are approved.

## Service topology

Deploy the product as three independently managed runtime components:

1. **Web frontend** — Next.js app in `apps/web`, suitable for Vercel.
2. **API** — NestJS service, built with `infrastructure/api.Dockerfile`. It must run as a persistent Node.js/container service with network access to PostgreSQL.
3. **Scanner worker** — long-running outbound-only worker in `infrastructure/scanner.Dockerfile`. It must not have public ingress or a database credential.

Use managed PostgreSQL 16 or later. Run SQL migrations as a separate, controlled release task using a migration credential. The API runtime must use the restricted application database role; do not run migrations from the API startup process.

## Vercel frontend

Create a Vercel project linked to `Vorqara/vorqara-code`:

- Framework: Next.js
- Root directory: `apps/web`
- Enable source files outside the root directory because the app consumes monorepo workspace packages.
- Production branch: `main`
- Deploy feature branches as Preview deployments; do not change the production branch to a feature branch.

Configure the public build-time variable separately for Preview and Production:

- `NEXT_PUBLIC_API_BASE_URL`: the HTTPS origin of the API environment that matches that frontend environment.

Never set API secrets, database credentials, OAuth secrets, worker tokens or AI provider keys as `NEXT_PUBLIC_*` variables. The API base URL is embedded into the frontend at build time, so redeploy after changing it. Do not point Preview builds at the production API.

## API container

Build from the repository root:

```bash
docker build -f infrastructure/api.Dockerfile -t vorqara-code-api .
```

Expose only the configured API port (default `4000`). Configure the following server-side variables using the secret manager and environment-specific values:

- `NODE_ENV=production`
- `API_PORT`
- `API_ALLOWED_ORIGINS`: exact HTTPS frontend origin(s), comma-separated, no trailing slash.
- `DATABASE_URL`: restricted runtime role connection string.
- `AUTH_CHALLENGE_SECRET`
- `RESEND_API_KEY`, `RESEND_FROM_EMAIL`
- GitHub App credentials and webhook secret as listed in `.env.example` and `GITHUB_APP_SETUP.md`.
- GitLab OAuth credentials and independent state/token-encryption keys if GitLab is enabled.
- AI provider settings only if AI Security Intelligence is enabled.
- `SCANNER_API_TOKEN`: shared only with the scanner API and worker; keep it out of browser configuration.

Health probes:

- Liveness: `GET /api/health/live`
- Readiness (includes database connectivity): `GET /api/health/ready`

The API must use HTTPS externally. Configure CORS for the exact frontend origin with credentials enabled. Session cookies are HttpOnly, Secure in production, SameSite=Lax and scoped to `/api`.

## Scanner worker

Build from the repository root:

```bash
docker build -f infrastructure/scanner.Dockerfile -t vorqara-code-scanner .
```

Run as a background worker with:

- No inbound ports or public ingress.
- A dedicated service identity and `SCANNER_API_TOKEN`. The worker generates a unique lease identity at process startup; do not configure or reuse a stable `SCANNER_WORKER_ID`.
- `SCANNER_API_BASE_URL` set to the matching API environment.
- `SCANNER_GITLAB_BASE_URL` set to the exact GitLab HTTPS origin when self-managed GitLab is used.
- CPU, memory, process, disk, temporary-storage and wall-clock limits.
- Restricted egress to the API, configured source-control provider(s), and scanner services required for operation.
- No Docker socket, host mounts, cloud metadata access or database network access.

The container image alone is not a complete sandbox. Do not enable external repository scanning until the runtime isolation controls and lease/retry behaviour have passed staging acceptance.

For a Docker-based staging worker, use container-enforced limits rather than
relying only on scanner flags. Example template (replace the image tag and
supply secrets through the deployment secret manager):

```bash
docker run -d --name vorqara-code-scanner \
  --restart unless-stopped \
  --read-only \
  --memory=2g --memory-swap=2g --cpus=2 --pids-limit=128 \
  --security-opt=no-new-privileges --cap-drop=ALL \
  --tmpfs /tmp:rw,nosuid,nodev,size=1g,uid=1000,gid=1000,mode=0700 \
  --network scanner-egress \
  --env SCANNER_API_BASE_URL \
  --env SCANNER_API_TOKEN \
  --env SCANNER_WORKER_ID \
  --env HOME=/tmp --env TMPDIR=/tmp \
  vorqara-code-scanner:staging
```

The `scanner-egress` network name is illustrative: it must be backed by a
host/provider firewall or egress proxy that allows only the selected API,
GitHub/GitLab origins and scanner services, and blocks cloud metadata and
unneeded private-network destinations. A normal unrestricted Docker bridge
does not satisfy this requirement. The 1 GiB temporary filesystem is a
container-wide bound, not a per-job quota; keep worker concurrency at one
until per-job isolation and quotas are implemented and tested. Tune the
limits only after representative staging load tests. This command is a
deployment template, not a claim that a worker has been provisioned.

## OAuth and webhook callback URLs

After the API host and frontend host are approved, configure exact URLs:

- GitHub App setup URL: `https://<API_HOST>/api/integrations/github/callback`
- GitHub App OAuth callback: `https://<API_HOST>/api/integrations/github/oauth/callback`
- GitHub webhook: `https://<API_HOST>/api/integrations/github/webhook`
- GitLab OAuth callback: `https://<API_HOST>/api/integrations/gitlab/callback`

The GitHub App webhook must subscribe to Installation and Installation repositories events and use a dedicated webhook secret. Do not enable GitHub/GitLab production callbacks until the corresponding provider applications are configured and tested against staging.

## URL and environment separation

Use distinct frontend and API origins for Preview/Staging and Production. The browser API URL, API CORS allowlist, OAuth callback URLs and webhook URLs must all refer to the same environment. Do not reuse production secrets in Preview or Staging.

The frontend may use a Vercel-generated Preview URL initially. For production, choose and approve the exact app/API hostnames before creating DNS records. DNS ownership, TLS, cookie behaviour, OAuth redirects and webhook delivery must be tested end to end.

## Release sequence

1. Merge only after the final consolidation PR has passing CI and review.
2. Select the API/database/worker hosting provider and approve its security and cost trade-offs.
3. Provision a non-production PostgreSQL environment and restricted roles.
4. Apply migrations to staging; verify rollback/restore procedures.
5. Deploy the API container and outbound-only scanner worker.
6. Configure staging email, GitHub App, GitLab OAuth and AI provider credentials.
7. Deploy the Vercel frontend Preview with the staging API URL.
8. Run real inbox authentication, GitHub/GitLab OAuth, repository inventory, SAST/SCA/secret fixtures, finding lifecycle, queue lease/retry and tenant-isolation acceptance tests.
9. Complete monitoring, alerting, backup/restore drill and independent security review.
10. Obtain explicit release approval before production secrets, DNS, OAuth callback changes, customer repository access or production deployment.
