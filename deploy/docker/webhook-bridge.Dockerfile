# syntax=docker/dockerfile:1.10
#
# cvecatcher webhook-bridge: receives GitHub (and other) webhooks, verifies signatures and
# turns them into Temporal signals. The only component exposed to the public internet.
# No scanners or external tools: a plain Node 22 runtime plus the app's workspace deps.
#
# Build from the repository root:
#   docker build -f deploy/docker/webhook-bridge.Dockerfile -t cvecatcher-webhook-bridge:dev .
#
# Runtime contract: uid/gid 10001, read-only root FS (only /tmp is writable), listens on $PORT (8080).

ARG NODE_VERSION=22.23.5
ARG DEBIAN_RELEASE=bookworm
ARG PNPM_VERSION=10.28.0
ARG TSX_VERSION=4.23.15

FROM node:${NODE_VERSION}-${DEBIAN_RELEASE}-slim AS app
ARG PNPM_VERSION TSX_VERSION
ARG APP_PACKAGE=@cvecatcher/webhook-bridge
ENV PNPM_HOME=/pnpm CI=true
RUN npm install --global "pnpm@${PNPM_VERSION}" --no-audit --no-fund \
 && npm install --prefix /opt/tsx --omit=dev --no-audit --no-fund "tsx@${TSX_VERSION}"
WORKDIR /src
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json ./
RUN pnpm fetch
COPY packages ./packages
COPY products ./products
COPY apps ./apps
COPY tsconfig.base.json ./
RUN pnpm install --offline --frozen-lockfile \
 && pnpm --filter "${APP_PACKAGE}" deploy --legacy --prod /out/app

FROM node:${NODE_VERSION}-${DEBIAN_RELEASE}-slim AS runtime
LABEL org.opencontainers.image.title="cvecatcher-webhook-bridge" \
      org.opencontainers.image.source="https://github.com/harsh010ster/cvecatcher-oss" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tini \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 vc \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin vc
COPY --from=app /opt/tsx /opt/tsx
COPY --from=app /out/app /app
ENV NODE_ENV=production HOME=/tmp TMPDIR=/tmp PORT=8080
WORKDIR /app
USER 10001:10001
VOLUME ["/tmp"]
EXPOSE 8080
ENTRYPOINT ["/usr/bin/tini", "--", "node", "--enable-source-maps", "--import", "/opt/tsx/node_modules/tsx/dist/loader.mjs"]
CMD ["src/main.ts"]
