# syntax=docker/dockerfile:1.10
#
# cvecatcher CLI: the single-file bundle (apps/cli, `pnpm --filter @cvecatcher/cli bundle`) plus the external
# tools a scan shells out to (cdxgen for repo SBOMs, syft for `--image`, git, unzip).
#
# Build from the repository root:
#   docker build -f deploy/docker/cli.Dockerfile -t cvecatcher .
# Run (reports are written into the scanned directory; --user lets the container write there as you):
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" -v cvecatcher-cache:/cache cvecatcher scan /src
#
# Tool versions and checksums are the worker image's (deploy/docker/TOOLS.md); bump them together.
# Runtime contract (same as the other images, see deploy/docker/README.md):
#   * runs as uid/gid 10001 by default (any uid works: /cache and /tmp are world-writable with the sticky bit)
#   * /cache (VOLUME) holds the advisory database, the downloaded OSV dumps and the bundle's extracted runtime,
#     so only the first run downloads; /src is the checkout to scan
#   * compatible with --read-only (only /cache and /tmp are written)

# ------------------------------------------------------------------ pinned versions
ARG NODE_VERSION=22.23.5
ARG DEBIAN_RELEASE=bookworm
ARG PNPM_VERSION=10.28.0
# Not used at runtime (the bundle needs no TypeScript loader); kept so the version table stays one table.
ARG TSX_VERSION=4.23.15
ARG SYFT_VERSION=1.57.2
ARG SYFT_SHA256_AMD64=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
ARG SYFT_SHA256_ARM64=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
ARG CDXGEN_VERSION=12.9.3

# ------------------------------------------------------------------ syft (prebuilt static binary, checksum-verified)
FROM debian:${DEBIAN_RELEASE}-slim AS binaries
ARG TARGETARCH
ARG SYFT_VERSION SYFT_SHA256_AMD64 SYFT_SHA256_ARM64
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN case "${TARGETARCH:-amd64}" in \
      amd64) syft_sha="${SYFT_SHA256_AMD64}" ;; \
      arm64) syft_sha="${SYFT_SHA256_ARM64}" ;; \
      *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSLo syft.tgz "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${TARGETARCH:-amd64}.tar.gz"; \
    echo "${syft_sha}  syft.tgz" | sha256sum -c -; \
    mkdir -p /out; \
    tar -xzf syft.tgz -C /out syft; \
    chmod 0755 /out/syft; \
    /out/syft version >/dev/null

# ------------------------------------------------------------------ cdxgen (npm; registry integrity-checked by npm)
# A global install keeps cdxgen's dependencies inside its own package directory
# (/opt/cdxgen/lib/node_modules/@cyclonedx/cdxgen/node_modules), which is all the scan's cdxgen sandbox may read.
FROM node:${NODE_VERSION}-${DEBIAN_RELEASE}-slim AS cdxgen
ARG CDXGEN_VERSION
RUN npm install --global --prefix /opt/cdxgen --omit=dev --no-audit --no-fund "@cyclonedx/cdxgen@${CDXGEN_VERSION}" \
 && ln -s cdxgen.js /opt/cdxgen/lib/node_modules/@cyclonedx/cdxgen/bin/cdxgen \
 && /opt/cdxgen/lib/node_modules/@cyclonedx/cdxgen/bin/cdxgen --version

# ------------------------------------------------------------------ bundle (pnpm workspace -> one .mjs file)
FROM node:${NODE_VERSION}-${DEBIAN_RELEASE}-slim AS bundle
ARG PNPM_VERSION
ENV CI=true
RUN npm install --global "pnpm@${PNPM_VERSION}" --no-audit --no-fund
WORKDIR /src
# Lockfile first so the dependency fetch layer is cached across source edits.
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json ./
RUN pnpm fetch
COPY packages ./packages
COPY products ./products
COPY apps ./apps
COPY tsconfig.base.json ./
RUN pnpm install --offline --frozen-lockfile \
 && pnpm --filter @cvecatcher/cli bundle --outfile /out/cvecatcher.mjs \
 && node /out/cvecatcher.mjs --version

# ------------------------------------------------------------------ runtime
FROM node:${NODE_VERSION}-${DEBIAN_RELEASE}-slim AS runtime
ARG SYFT_VERSION CDXGEN_VERSION
LABEL org.opencontainers.image.title="cvecatcher" \
      org.opencontainers.image.description="cvecatcher scan: dependency vulnerability report for a checkout or a container image" \
      org.opencontainers.image.source="https://github.com/harsh010ster/cvecatcher-oss" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.cvecatcher.tools.syft="${SYFT_VERSION}" \
      io.cvecatcher.tools.cdxgen="${CDXGEN_VERSION}"

# git: revision of the checkout (and cdxgen); unzip: OSV dumps; tini: PID 1 signal handling.
# safe.directory: the mounted checkout belongs to the host user, not to the container's uid.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git unzip tini \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory '*' \
 && groupadd --gid 10001 vc \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin vc \
 && mkdir -p /cache /src \
 && chmod 1777 /cache

COPY --from=binaries /out/syft /usr/local/bin/syft
COPY --from=cdxgen /opt/cdxgen /opt/cdxgen
COPY --from=bundle --chmod=0755 /out/cvecatcher.mjs /opt/cvecatcher/cvecatcher.mjs
# CI systems that replace the entrypoint (GitLab) call `cvecatcher` by name.
RUN ln -s /opt/cvecatcher/cvecatcher.mjs /usr/local/bin/cvecatcher

# cdxgen runs under the Node permission model with read access to its own package directory only, so the `cdxgen`
# found on PATH lives inside that directory (bin/cdxgen -> cdxgen.js, made above): a /usr/local/bin or .bin symlink
# is outside it, and Node is then denied reading its own entry point (ERR_ACCESS_DENIED).

# Everything written goes to /cache (volume) or /tmp. CVECATCHER_DB_DIR is the default for --db (see
# apps/cli/build/entry.mjs); the OSV dumps land next to it in /cache/osv-mirror; XDG_CACHE_HOME holds the
# bundle's extracted runtime (PGlite, migrations), one directory per bundle version.
ENV NODE_ENV=production \
    PATH=/opt/cdxgen/lib/node_modules/@cyclonedx/cdxgen/bin:/usr/local/bin:/usr/bin:/bin \
    HOME=/tmp \
    TMPDIR=/tmp \
    XDG_CACHE_HOME=/cache \
    CVECATCHER_DB_DIR=/cache/advisories \
    npm_config_cache=/tmp/npm \
    npm_config_update_notifier=false \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    CDXGEN_TEMP_DIR=/tmp \
    FETCH_LICENSE=false

WORKDIR /src
USER 10001:10001
VOLUME ["/cache", "/tmp"]
ENTRYPOINT ["/usr/bin/tini", "--", "node", "/opt/cvecatcher/cvecatcher.mjs"]
CMD ["--help"]
