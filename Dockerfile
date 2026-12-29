# Standalone image, built from a checkout of this repo alone (CI, flect deploy):
#   docker build --platform linux/amd64 -t auth-service:<tag> .
#
# package.json names its @baseworks/* siblings as `workspace:*` (the private
# monorepo). The builder rewrites them to their published npm versions
# (.github/scripts/standalone-deps.mjs). tsup bundles the @baseworks/* deps into
# dist (see tsup.config.ts noExternal); the runtime dependencies (jose, ioredis)
# are installed in the builder, so the runtime stage needs no npm. Local dev
# uses the shared plane image (Dockerfile.workspace).
#
# No signing key is baked in or generated here: AUTH_SIGNING_KEY is set at run
# time by the operator, and auth refuses to sign without it.

# node:22.24.0-alpine (node:22-alpine on 2026-12-11); Dependabot (docker) keeps the digest current.
FROM node:22.24.0-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS builder
WORKDIR /app
# npm 10 (Node 22's) crashes on the overrides standalone-deps.mjs writes
# ("Cannot read properties of null (reading 'edgesOut')"); npm 11 does not.
RUN npm install -g npm@11.21.3 --no-audit --no-fund

COPY .github/scripts/standalone-deps.mjs ./.github/scripts/
# package-lock.json is a pre-monorepo leftover and is not copied.
COPY package.json ./
RUN node .github/scripts/standalone-deps.mjs package.json \
 && npm install --no-audit --no-fund

COPY tsconfig.json tsup.config.ts ./
COPY src ./src
# `npm run build` is `vitest run && tsup`: the tests run in CI's check job, not here.
RUN npx tsup

# The runtime dependencies (package.json `dependencies`, kept external by tsup),
# installed here so the runtime needs no npm. The runtime package.json carries the
# service's name and version: app.ts reads its version from ../package.json.
COPY package.json /tmp/service.json
RUN mkdir /runtime \
 && cd /runtime \
 && node -e 'const p=require("/tmp/service.json");require("fs").writeFileSync("package.json",JSON.stringify({name:p.name,version:p.version,private:true,type:"module",dependencies:p.dependencies}))' \
 && npm install --no-audit --no-fund --omit=dev


# node:22.24.0-alpine (node:22-alpine on 2026-12-11)
FROM node:22.24.0-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
LABEL org.opencontainers.image.source="https://github.com/dotlabshq/auth-service" \
      org.opencontainers.image.description="auth-service: the baseworks realm's sign-in gate and token issuer"

# No package managers at runtime: npm, npx, corepack and yarn come with the base image.
# The base image's busybox lags Alpine's fixes (CVE-2026-124747 in 1.38.0-r9): upgraded here
# until Dependabot's digest carries it.
RUN apk upgrade --no-cache busybox busybox-binsh \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-* \
 && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg \
 && adduser -S -u 1001 svc

WORKDIR /app
COPY --from=builder /runtime/package.json /runtime/package-lock.json ./
COPY --from=builder /runtime/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
# Served at /openapi.yaml (app.ts reads ../openapi.yaml beside dist).
COPY openapi.yaml ./

ENV NODE_ENV=production
ENV PORT=3000
EXPOSE 3000
USER svc

CMD ["node", "dist/index.js"]

# Where a realm's gateway publishes this service (workspace ADR 0014): Traefik's docker
# provider reads these from the container, so a compose file needs no route file. A
# deployment changes a path by setting the same label on the container. The internal
# routes (`/_`) are published nowhere: services reach each other by name.
LABEL traefik.enable="true" \
      traefik.http.services.bw-auth.loadbalancer.server.port="3000" \
      traefik.http.routers.bw-auth-pages.rule="PathPrefix(`/auth`)" \
      traefik.http.routers.bw-auth-pages.service="bw-auth" \
      traefik.http.routers.bw-auth-pages.middlewares="bw-auth-pages-strip,bw-auth-pages-to" \
      traefik.http.middlewares.bw-auth-pages-strip.stripprefix.prefixes="/auth" \
      traefik.http.middlewares.bw-auth-pages-to.addprefix.prefix="/ui" \
      traefik.http.routers.bw-auth-api.rule="PathPrefix(`/v1/auth`)" \
      traefik.http.routers.bw-auth-api.service="bw-auth" \
      traefik.http.routers.bw-auth-api.middlewares="bw-auth-api-strip,bw-auth-api-to" \
      traefik.http.middlewares.bw-auth-api-strip.stripprefix.prefixes="/v1/auth" \
      traefik.http.middlewares.bw-auth-api-to.addprefix.prefix="/api" \
      traefik.http.routers.bw-auth-as-metadata.rule="Path(`/.well-known/oauth-authorization-server`)" \
      traefik.http.routers.bw-auth-as-metadata.service="bw-auth" \
      traefik.http.routers.bw-auth-as-metadata.middlewares="bw-auth-as-metadata-to" \
      traefik.http.middlewares.bw-auth-as-metadata-to.replacepath.path="/api/.well-known/oauth-authorization-server"

# The other services of the realm, by name (workspace ADR 0014; Flect RFC-0023): in a
# compose file and in a Flect scope the service name is the host name. Set one to
# another address to change it, or to an empty value when the realm has no such service.
ENV IAM_SERVICE_URL=http://iam:3000 \
    ORG_SERVICE_URL=http://org:3000
