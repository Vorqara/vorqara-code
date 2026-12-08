# Build the API from the monorepo root:
# docker build -f infrastructure/api.Dockerfile -t vorqara-code-api .
FROM node:22-bookworm-slim AS build
WORKDIR /app

# Copy workspace manifests first so dependency installation is cacheable.
COPY package.json package-lock.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY packages/shared/package.json packages/shared/package.json
COPY workers/scanner/package.json workers/scanner/package.json

RUN npm ci
COPY . .
RUN npm run build:shared && npm run build:api

FROM node:22-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV API_PORT=4000

# Install only the API workspace's production dependencies.
COPY package.json package-lock.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY packages/shared/package.json packages/shared/package.json
COPY workers/scanner/package.json workers/scanner/package.json
RUN npm ci --omit=dev --workspace=@vorqara/api

COPY --from=build /app/apps/api/dist ./apps/api/dist
COPY --from=build /app/packages/shared/dist ./packages/shared/dist

EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.API_PORT || 4000) + '/api/health/live').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
CMD ["node", "apps/api/dist/main.js"]
