# syntax=docker/dockerfile:1.10
#
# cvecatcher worker: the Temporal worker that runs every activity that shells out
# (SBOM generation, scanners, reachability, secret scan, Renovate-based fixes).
#
# Build from the repository root:
#   docker build -f deploy/docker/worker.Dockerfile -t cvecatcher-worker:dev .
#
# Every external tool is pinned by version AND sha256 (per architecture). Versions are
# documented in deploy/docker/TOOLS.md; deploy/docker/tests/check-dockerfiles.mjs fails
# if the two drift apart. Bump them together, deliberately.
#
# Runtime contract (see deploy/docker/README.md):
#   * runs as uid/gid 10001 (non-root), no setuid binaries needed
#   * compatible with readOnlyRootFilesystem: the only writable paths are /tmp and /work,
#     which Kubernetes mounts as emptyDir volumes (Docker: --read-only --tmpfs /tmp --tmpfs /work)

# ------------------------------------------------------------------ pinned versions
ARG NODE_VERSION=22.23.5
# Renovate >= 43 requires Node 24; it gets its own private Node runtime (see TOOLS.md).
ARG RENOVATE_NODE_VERSION=24.22.3
ARG GO_VERSION=1.27.4
ARG DEBIAN_RELEASE=bookworm

ARG SYFT_VERSION=1.57.2
ARG SYFT_SHA256_AMD64=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
ARG SYFT_SHA256_ARM64=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
ARG OSV_SCANNER_VERSION=2.7.1
ARG OSV_SCANNER_SHA256_AMD64=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG OSV_SCANNER_SHA256_ARM64=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
ARG GOVULNCHECK_VERSION=1.10.0
ARG CDXGEN_VERSION=12.9.3
ARG RENOVATE_VERSION=45.3.2
ARG TSX_VERSION=4.23.15
ARG PNPM_VERSION=10.28.0

# ------------------------------------------------------------------ govulncheck (built from source, static)
FROM golang:${GO_VERSION}-${DEBIAN_RELEASE} AS govulncheck
ARG GOVULNCHECK_VERSION
RUN CGO_ENABLED=0 GOBIN=/out GOFLAGS=-trimpath \
      go install golang.org/x/vuln/cmd/govulncheck@v${GOVULNCHECK_VERSION} \
 && /out/govulncheck -version

# ------------------------------------------------------------------ prebuilt static binaries, checksum-verified
FROM debian:${DEBIAN_RELEASE}-slim AS binaries
ARG TARGETARCH
ARG SYFT_VERSION SYFT_SHA256_AMD64 SYFT_SHA256_ARM64
ARG OSV_SCANNER_VERSION OSV_SCANNER_SHA256_AMD64 OSV_SCANNER_SHA256_ARM64
ARG GITLEAKS_VERSION GITLEAKS_SHA256_AMD64 GITLEAKS_SHA256_ARM64
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN case "${TARGETARCH:-amd64}" in \
      amd64) syft_sha="${SYFT_SHA256_AMD64}"; osv_sha="${OSV_SCANNER_SHA256_AMD64}"; gl_sha="${GITLEAKS_SHA256_AMD64}"; gl_arch=x64 ;; \
      arm64) syft_sha="${SYFT_SHA256_ARM64}"; osv_sha="${OSV_SCANNER_SHA256_ARM64}"; gl_sha="${GITLEAKS_SHA256_ARM64}"; gl_arch=arm64 ;; \
      *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    arch="${TARGETARCH:-amd64}"; \
    curl -fsSLo syft.tgz "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${arch}.tar.gz"; \
    echo "${syft_sha}  syft.tgz" | sha256sum -c -; \
    curl -fsSLo osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${arch}"; \
    echo "${osv_sha}  osv-scanner" | sha256sum -c -; \
    curl -fsSLo gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gl_arch}.tar.gz"; \
    echo "${gl_sha}  gitleaks.tgz" | sha256sum -c -; \
    mkdir -p /out; \
    tar -xzf syft.tgz -C /out syft; \
    tar -xzf gitleaks.tgz -C /out gitleaks; \
    install -m 0755 osv-scanner /out/osv-scanner; \
    chmod 0755 /out/*; \
    /out/syft version >/dev/null; /out/osv-scanner --version >/dev/null; /out/gitleaks version >/dev/null

# ------------------------------------------------------------------ cdxgen (npm, runs on the app's Node 22)
FROM node:${NODE_VERSION}-${DEBIAN_RELEASE}-slim AS cdxgen
ARG CDXGEN_VERSION
RUN npm install --prefix /opt/cdxgen --omit=dev --no-audit --no-fund \
      "@cyclonedx/cdxgen@${CDXGEN_VERSION}" \
 && node /opt/cdxgen/node_modules/@cyclonedx/cdxgen/bin/cdxgen.js --version

# ------------------------------------------------------------------ renovate (needs Node 24: private runtime)
FROM node:${RENOVATE_NODE_VERSION}-${DEBIAN_RELEASE}-slim AS renovate
ARG RENOVATE_VERSION
RUN npm install --prefix /opt/renovate --omit=dev --no-audit --no-fund "renovate@${RENOVATE_VERSION}" \
 && mkdir -p /opt/renovate/bin \
 && cp "$(command -v node)" /opt/renovate/bin/node \
 && printf '#!/bin/sh\nexec /opt/renovate/bin/node /opt/renovate/node_modules/renovate/dist/renovate.js "$@"\n' > /opt/renovate/bin/renovate \
 && printf '#!/bin/sh\nexec /opt/renovate/bin/node /opt/renovate/node_modules/renovate/dist/config-validator.js "$@"\n' > /opt/renovate/bin/renovate-config-validator \
 && chmod 0755 /opt/renovate/bin/* \
 && /opt/renovate/bin/renovate --version

# ------------------------------------------------------------------ application (pnpm workspace -> self-contained /out/app)
FROM node:${NODE_VERSION}-${DEBIAN_RELEASE}-slim AS app
ARG PNPM_VERSION TSX_VERSION
ARG APP_PACKAGE=@cvecatcher/worker
ENV PNPM_HOME=/pnpm CI=true
RUN npm install --global "pnpm@${PNPM_VERSION}" --no-audit --no-fund \
 && npm install --prefix /opt/tsx --omit=dev --no-audit --no-fund "tsx@${TSX_VERSION}"
WORKDIR /src
# Lockfile first so the dependency fetch layer is cached across source edits.
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json ./
RUN pnpm fetch
COPY packages ./packages
COPY products ./products
COPY apps ./apps
COPY tsconfig.base.json ./
RUN pnpm install --offline --frozen-lockfile \
 && pnpm --filter "${APP_PACKAGE}" deploy --legacy --prod /out/app

# ------------------------------------------------------------------ runtime
FROM node:${NODE_VERSION}-${DEBIAN_RELEASE}-slim AS runtime
ARG SYFT_VERSION OSV_SCANNER_VERSION GITLEAKS_VERSION GOVULNCHECK_VERSION CDXGEN_VERSION RENOVATE_VERSION GO_VERSION
LABEL org.opencontainers.image.title="cvecatcher-worker" \
      org.opencontainers.image.description="cvecatcher Temporal worker with pinned SBOM, scanner and fix tooling" \
      org.opencontainers.image.source="https://github.com/harsh010ster/cvecatcher-oss" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.cvecatcher.tools.syft="${SYFT_VERSION}" \
      io.cvecatcher.tools.cdxgen="${CDXGEN_VERSION}" \
      io.cvecatcher.tools.osv-scanner="${OSV_SCANNER_VERSION}" \
      io.cvecatcher.tools.govulncheck="${GOVULNCHECK_VERSION}" \
      io.cvecatcher.tools.go="${GO_VERSION}" \
      io.cvecatcher.tools.gitleaks="${GITLEAKS_VERSION}" \
      io.cvecatcher.tools.renovate="${RENOVATE_VERSION}"

# git: cdxgen, gitleaks (git mode) and renovate all need it. tini: PID 1 signal handling.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git tini \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 vc \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /work/home --shell /usr/sbin/nologin vc \
 && mkdir -p /work /var/lib/cvecatcher/feeds \
 && chown 10001:10001 /work

# govulncheck source mode shells out to `go list`, so the Go toolchain ships too.
COPY --from=govulncheck /usr/local/go /usr/local/go
COPY --from=govulncheck /out/govulncheck /usr/local/bin/govulncheck
COPY --from=binaries /out/ /usr/local/bin/
COPY --from=cdxgen /opt/cdxgen /opt/cdxgen
COPY --from=renovate /opt/renovate /opt/renovate
COPY --from=app /opt/tsx /opt/tsx
COPY --from=app /out/app /app
RUN ln -s /opt/cdxgen/node_modules/.bin/cdxgen /usr/local/bin/cdxgen \
 && ln -s /opt/renovate/bin/renovate /usr/local/bin/renovate \
 && ln -s /opt/renovate/bin/renovate-config-validator /usr/local/bin/renovate-config-validator

# Everything a tool might write goes under /work (emptyDir) or /tmp, never the root FS.
ENV NODE_ENV=production \
    PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin \
    HOME=/work/home \
    TMPDIR=/tmp \
    XDG_CACHE_HOME=/work/cache \
    XDG_CONFIG_HOME=/work/config \
    GOPATH=/work/go \
    GOCACHE=/work/cache/go-build \
    GOMODCACHE=/work/go/pkg/mod \
    GOTOOLCHAIN=local \
    GOTELEMETRY=off \
    npm_config_cache=/work/cache/npm \
    npm_config_update_notifier=false \
    RENOVATE_BASE_DIR=/work/renovate \
    RENOVATE_CACHE_DIR=/work/cache/renovate \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    CDXGEN_TEMP_DIR=/tmp \
    VC_FEED_MIRROR_DIR=/var/lib/cvecatcher/feeds/current

WORKDIR /app
USER 10001:10001
VOLUME ["/tmp", "/work"]
# The app package's src/main.ts is the process entrypoint (owned by the app's work package).
ENTRYPOINT ["/usr/bin/tini", "--", "node", "--enable-source-maps", "--import", "/opt/tsx/node_modules/tsx/dist/loader.mjs"]
CMD ["src/main.ts"]
