# deploy/prod: cvecatcher on one server

One Docker Compose stack for a 4 vCPU / 8 GB server, run by one person. Operations: **[RUNBOOK.md](RUNBOOK.md)** (first install, monitoring, backups, upgrade, rollback,
restore, rotating secrets, the server is down).

```
             internet ──► :80/:443 caddy (TLS, Let's Encrypt)
                              │ app.  ──► web ──► api
                              │ app./status ──► status ──► every /healthz,/readyz + backup age + disk
                              │ api.  ──► api ─────────────┐
                              │ hooks.──► webhook-bridge ──┤
                              ▼                            ▼
  edge network (internet)                   core network (internal, no internet)
                                                  postgres ◄── worker, api, webhook-bridge, backup
                                                       ▲        temporal ◄── worker, api, webhook-bridge
                         backup ──► S3 (age-encrypted) │
                         worker ──► Git hosts, feeds (egress network)
```

| File | What |
|---|---|
| `docker-compose.yml` | postgres 16 (WAL archiving), temporal (auto-setup, on the same Postgres), migrate (one-shot), worker, api, web, webhook-bridge, caddy, status, backup; temporal-ui under the `ops` profile |
| `.env.example` | every setting and secret, documented, no values. `scripts/init-env.sh` copies it to `.env` with generated secrets |
| `Caddyfile` | `app.`, `api.`, `hooks.` + `app./status`, HSTS, access logs without query strings/cookies |
| `postgres/10-init.sh` | first-start roles and databases: `vc_app`, `temporal`, the apps' logins `vc_api`, `vc_worker`, `vc_bridge` |
| `migrate/` | the one-shot `migrate` service (runs in the worker image): `migrate.mjs` (all migrations, as the owner), `roles.mjs` (the apps' logins, grants, passwords) |
| `backup/` | backup image (Postgres 16 client, age, rclone from Debian): `backup.sh` nightly, `restore.sh`, `basebackup.sh` weekly, `pitr.sh` |
| `status/status.mjs` | the status page (no dependencies, stock Node image) |
| `scripts/` | host-side: `init-env.sh`, `upgrade.sh`, `rollback.sh`, `backup-now.sh`, `restore.sh`, `pitr.sh` |

## Design decisions

- **Compose, not Kubernetes.** One server, one person: `docker compose` gives restart policies, health checks,
  resource limits and log rotation without a control plane to run. The Helm chart (`deploy/helm`) is for larger
  installations.
- **Images are built on the server** from `deploy/docker/*.Dockerfile`, tagged
  with the git revision (`VC_IMAGE_TAG`). No registry needed; rollback = switch the tag back.
- **Secrets in one `.env`** (mode 600, git-ignored), passed per service: each container receives only the variables
  listed for it in `docker-compose.yml` (the web app never sees the KMS master key; Postgres never sees the GitHub key).
  Images contain no configuration.
- **Isolation:** only Caddy publishes ports. Postgres and Temporal sit on `core`, an internal network without a route
  to the internet. App containers run as uid 10001 with a read-only root filesystem, no capabilities and `no-new-privileges`.
- **One Postgres for everything** (product, Temporal): one thing to tune, back up and restore.
- **Database roles: least privilege.** See "Database roles" below.
- **Two modes from one stack:** `VC_HOSTED=1` (default) is multi-tenant with its own sign-in; `VC_HOSTED=0` is one
  tenant behind your own OIDC issuer. See "Settings per service" below.
- **Health checks** use `node -e fetch(...)` (the images ship no curl): `/readyz` for the worker (database +
  Temporal workers running), `/healthz` elsewhere; Postgres `pg_isready`, Temporal `cluster health`, Caddy its admin
  API, backup `pg_isready` + last attempt ok.
- **`/tmp` of the worker is on disk**, emptied at every start: scans unpack OSV dumps (the npm one is ~250 MB) into
  `$TMPDIR`, which would fill a RAM-backed `/tmp`.
- **Backups:** `pg_dump` (portable across Postgres versions and servers) encrypted with [age](https://age-encryption.org)
  to a public key: the server cannot read its own backups. rclone talks to any S3-compatible provider. WAL archiving
  plus weekly base backups give point-in-time copies on the same server for "undo a mistake".
- **Monitoring with free tiers:** the status page aggregates every health check, the backup age and the disk;
  UptimeRobot watches it from outside, healthchecks.io gets heartbeats (silence = alarm). See RUNBOOK.md.

## Database roles

| Login | Used by | Can |
|---|---|---|
| `cvecatcher` (owner, superuser) | `migrate` (one-shot), `backup`, the operator (`psql`) | everything. Migrations need it: they create the `BYPASSRLS` NOLOGIN roles behind two SECURITY DEFINER functions (`vc_git_router`, `vc_coverage_rollup`) |
| `vc_worker` | worker | as `vc_app` (row-level security) plus: read/write `tenants` (bootstrapTenant), read `schema_migrations`. No CREATE anywhere |
| `vc_api` | api | as `vc_app` plus: read/write `tenants` (new workspaces), cross-tenant read of `usage_daily` (operator usage report), `product_events` and `product_feedback` (operator insights) |
| `vc_bridge` | webhook-bridge | as `vc_app` plus: read `tenants` |
| `temporal` | temporal | its two databases only |

- None of the app logins is a superuser, has `BYPASSRLS`, `CREATEROLE` or `CREATEDB`, so an app that is taken over
  cannot `RESET ROLE` out of `vc_app`, read another tenant's rows or widen its own rights. platform-core's
  `withTenant()` / `withPublic()` still switch to `vc_app` per transaction (each login is a member of it).
- What the apps do outside those transactions (`db.admin()`) is all listed above. The cross-tenant reads are
  SELECT-only row-level-security policies named `deploy_cross_tenant_read`, `TO` the login roles only: inside a
  tenant transaction (role `vc_app`) they do not apply, so tenant isolation is unchanged. They return tenant ids only.
- The `migrate` service runs before the apps on every `docker compose up` (they wait for it to exit 0), applies the
  migrations, then `roles.mjs`: creates missing logins, re-asserts their attributes (a role widened by hand is
  narrowed again), sets their passwords from `.env` (that is how they are rotated), and applies the grants. Idempotent.
- The worker runs with `VC_MIGRATIONS=external`: it does not call `migrate()`, it only reads `schema_migrations` and
  refuses to start while a migration is pending (the `migrate` service must run first).
- Restore: on a fresh server `10-init.sh` creates the logins, the backup's role dump (taken without passwords) adds nothing
  new, and the `migrate` run that `restore.sh` triggers with `docker compose up` sets passwords and grants from `.env`.

## Settings per service

Each service receives only the variables it reads (reference: apps/api/src/hosted/README.md):

| Group (compose anchor) | api | worker | webhook-bridge |
|---|---|---|---|
| on/off, public URLs (`https://app.`, `https://api.` from `VC_DOMAIN`), company identity, GHES URL (`x-hosted-env`) | ✓ | ✓ | ✓ |
| limits per workspace, private Git hosts (`x-limits-env`) | ✓ | ✓ | |
| e-mail: provider, sender, provider credentials, unsubscribe secrets (`x-email-env`) | ✓ | ✓ (alerts, digests) | |
| sign-in apps, session keys, API jobs, connect apps | ✓ | connect apps only (token refresh, as `VC_GIT_<HOST>_*`) | |
| Git host webhook secrets, Slack, registry, the GitHub App key | GitHub App | GitHub App | ✓ |

- `.env` keeps one name per value: the GitHub App is `GITHUB_APP_ID` / `GITHUB_APP_PRIVATE_KEY` and the webhook
  secrets `GITHUB_WEBHOOK_SECRET`, `SLACK_SIGNING_SECRET`, `REGISTRY_WEBHOOK_SECRET`; compose passes them under the
  hosted names too (`VC_GITHUB_APP_ID`, `VC_WEBHOOK_SECRET_GITHUB`, ...).
- `VC_APP_BASE_URL` is `https://app.<domain>`: the worker uses it for links into the web app. Unsubscribe links from
  api and worker go to `VC_PUBLIC_API_URL` (`https://api.<domain>/email/unsubscribe`), which the API serves.
- `VC_EMAIL_UNSUBSCRIBE_SECRETS` is generated by `init-env.sh` and given to api and worker, so rotation is a `.env`
  change. Left empty, both read the same SecretStore entry (`platform` / `email.unsubscribe_secret`, created once by
  whichever starts first); both need the same `VC_KMS_LOCAL_MASTER_KEY`, which they have.
- `check-prod.mjs` reads apps/api/src/hosted/README.md and fails if a documented variable does not reach the api.
- Registering the external apps and their callback URLs: RUNBOOK.md "Register the sign-in apps and the mail
  provider".

## Sizing (measured)

Measured on the test stack (`deploy/docker/tests/prod-stack.sh`), a 4-vCPU cloud
container, `docker stats` every 5 s. "Load" = an OSV feed sync triggered by hand (10k advisories ingested).

| Service | Idle | Peak under load | Limit (cpus / memory) | Node heap |
|---|---|---|---|---|
| postgres | 163 MiB | 273 MiB | 2 / 1280 MiB (`shared_buffers` 384 MB) | |
| temporal | 68 MiB | 91 MiB | 1 / 512 MiB | |
| worker | 311 MiB | 1653 MiB, 2.1 cores | 3 / 2560 MiB | 1536 MB |
| api | 126 MiB | 133 MiB | 1 / 384 MiB | 256 MB |
| web | 60 MiB | 66 MiB | 0.5 / 256 MiB | 160 MB |
| webhook-bridge | 54 MiB | 70 MiB | 0.5 / 192 MiB | 128 MB |
| caddy | 13 MiB | 14 MiB | 1 / 128 MiB | |
| status | 15 MiB | 29 MiB | 0.25 / 64 MiB | |
| backup | 1 MiB | 4 MiB (+ pg_dump) | 1 / 384 MiB | |
| **sum** | **~0.8 GiB** | | **5760 MiB** of 8192 | |

Limits are caps, not reservations; a 2 GB swap file (RUNBOOK step 5) absorbs the
rest. Not measured: a worker repository scan with cdxgen/Renovate (needs a GitHub App), a full first advisory sync of
every feed, Postgres after months of data. Re-measure with `docker stats` on your own repositories, and move to
16 GB (double worker/postgres limits) when the worker regularly passes 2 GB.

## Tests

| Test | Needs | What |
|---|---|---|
| `node deploy/docker/tests/check-prod.mjs` | Node | hermetic: health check, restart, log rotation and limits on every service; only Caddy publishes; Postgres/Temporal internal; images pinned and built from the repo; limits fit 8 GB; compose and `.env.example` agree; no secret values; Caddy sites; runbook sections |
| `node --test deploy/docker/tests/*.test.mjs` | Node | the status page, check-prod against deliberate breakages, the webhook bridge's start-up with a database (`bridge-main`), and the database roles (`prod-roles`: each app's real start-up and admin queries as its login on PGlite; RLS still holds). The last two run TypeScript from `ts/` through the repo's tsx (`pnpm install` first) |
| `deploy/docker/tests/prod-stack.sh` | Docker, network | fresh `.env` → whole stack healthy → TLS routing for all three hosts → status page → encrypted backup to S3 (SeaweedFS) → every volume deleted → `scripts/restore.sh` from S3 → data back, advisory rows not in the backup, WAL archiving on |

The first two run in CI; the last one is run by hand.
