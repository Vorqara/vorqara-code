# Build the TypeScript worker from the monorepo root:
# docker build -f infrastructure/scanner.Dockerfile -t vorqara-code-scanner .
FROM golang:1.27.3-bookworm AS osv-build
RUN CGO_ENABLED=0 go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1

FROM ghcr.io/gitleaks/gitleaks:v8.30.1 AS gitleaks

FROM node:22-bookworm-slim AS build
WORKDIR /repo
COPY package.json package-lock.json ./
COPY apps ./apps
COPY packages ./packages
COPY workers ./workers
COPY tsconfig.base.json ./
RUN npm ci
RUN npm run build:worker

FROM node:22-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV PATH="/opt/semgrep/bin:/usr/local/bin:/usr/bin:/bin"
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates git python3 python3-venv \
  && rm -rf /var/lib/apt/lists/* \
  && python3 -m venv /opt/semgrep \
  && /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.188.0 \
  && mkdir -p /opt/vorqara/gitleaks-ignore \
  && printf '[extend]\nuseDefault = true\n' > /opt/vorqara/gitleaks.toml \
  && : > /opt/vorqara/osv-scanner.toml
COPY workers/scanner/policies/semgrep.yml /opt/vorqara/semgrep.yml
COPY --from=osv-build /go/bin/osv-scanner /usr/local/bin/osv-scanner
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=build /repo/workers/scanner/dist ./dist
USER node
ENTRYPOINT ["node", "dist/index.js"]
