# deploy/docker: container images

| Image | Dockerfile | App package | Port | Notes |
|---|---|---|---|---|
| `cvecatcher-worker` | `worker.Dockerfile` | `@cvecatcher/worker` | none | Temporal worker + pinned tools ([TOOLS.md](TOOLS.md)) |
| `cvecatcher-api` | `api.Dockerfile` | `@cvecatcher/api` | 8080 | REST API + Temporal codec endpoint (`/codec`) |
| `cvecatcher-webhook-bridge` | `webhook-bridge.Dockerfile` | `@cvecatcher/webhook-bridge` | 8080 | only internet-facing component |
| `cvecatcher-web` | `web.Dockerfile` | `@cvecatcher/web` | 8080 | web app |
| `cvecatcher` | `cli.Dockerfile` | `@cvecatcher/cli` | none | the CLI, with syft and cdxgen ([INSTALL.md](../../apps/cli/INSTALL.md)) |

Build from the top folder of the code (the build context is the whole pnpm workspace):

```sh
git clone https://github.com/harsh010ster/cvecatcher-oss
cd cvecatcher-oss
for c in worker api webhook-bridge web; do
  docker build -f deploy/docker/$c.Dockerfile -t ghcr.io/harsh010ster/cvecatcher-$c:0.1.0 .
done
# multi-arch
docker buildx build --platform linux/amd64,linux/arm64 -f deploy/docker/worker.Dockerfile -t ... --push .
```

## Design

- **Multi-stage.** Tools are fetched in throwaway stages (`govulncheck`, `binaries`, `cdxgen`,
  `renovate`); the app is assembled with `pnpm deploy --legacy --prod`, which produces a
  self-contained `node_modules` with the workspace packages copied in. The runtime stage
  only copies results.
- **No build step.** Packages export `src/index.ts` and import with `.js` specifiers, so the
  runtime uses the `tsx` loader (`node --import /opt/tsx/.../loader.mjs src/main.ts`).
  tsx caches transpiled output in `$TMPDIR`, which is writable.
- **Pinned and verified.** Base images are pinned by version tag; downloaded binaries by
  version + sha256. For fully reproducible release builds, pin the base images by digest in CI
  (`--build-arg` is not enough; rewrite the `FROM` lines with `docker buildx imagetools inspect`
  output) and sign the result with cosign.
- **Non-root.** Every image runs as `10001:10001` (numeric, so `runAsNonRoot` can verify it).
- **Read-only root FS.** Writable paths are declared as `VOLUME`s: `/tmp` everywhere, plus
  `/work` (HOME, Go/npm/Renovate caches, clones) in the worker. The Helm chart mounts both as
  `emptyDir`. With plain Docker:
  ```sh
  docker run --read-only --tmpfs /tmp --tmpfs /work:uid=10001,gid=10001 --cap-drop ALL \
    --security-opt no-new-privileges cvecatcher-worker:dev
  ```
- **PID 1** is `tini`, so SIGTERM reaches Node and the Temporal worker drains cleanly.
- **Air-gapped feeds** are mounted read-only at `/var/lib/cvecatcher/feeds`; the worker reads
  `VC_FEED_MIRROR_DIR` (`.../feeds/current`). See `deploy/airgap/README.md`.

## Validation

```sh
node deploy/docker/tests/check-dockerfiles.mjs   # hermetic: pins match TOOLS.md, non-root, sha256s, etc.
docker build -f deploy/docker/worker.Dockerfile .  # needs Docker + network
docker run --rm --entrypoint sh cvecatcher-worker:dev -c \
  'syft version && cdxgen --version && osv-scanner --version && govulncheck -version && gitleaks version && renovate --version'
```
