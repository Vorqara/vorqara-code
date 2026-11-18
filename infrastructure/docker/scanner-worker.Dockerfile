# Scanner worker image.
# Runs with no inbound network exposure; communicates outbound to the API only.
# Scanner tools (semgrep, osv-scanner, gitleaks) are installed in the image.
FROM node:22-alpine

RUN apk add --no-cache git python3 py3-pip && \
    addgroup -S scanner && adduser -S scanner -G scanner

# Scanner tools are installed in the scanner integration milestone.
# semgrep:   pip install semgrep
# osv-scanner: downloaded release binary
# gitleaks:  downloaded release binary

WORKDIR /app

COPY package.json package-lock.json ./
COPY workers/scanner/package.json workers/scanner/package.json
COPY packages/shared/package.json packages/shared/package.json
RUN npm ci

COPY tsconfig.base.json ./
COPY packages/shared ./packages/shared
COPY workers/scanner ./workers/scanner
RUN npm run build:shared && npm run build:worker

USER scanner
CMD ["node", "workers/scanner/dist/index.js"]
