# Runbook: cvecatcher on one server

For one person with no ops team. Every command runs on the server, in `deploy/prod` of the checkout, unless it says
"on your computer". The stack is described in [README.md](README.md).

Contents: [First install](#first-install) ·
[Register the sign-in apps and the mail provider](#register-the-sign-in-apps-and-the-mail-provider) ·
[Operator access](#operator-access-flags-and-insights) · [Monitoring](#monitoring) · [Backups](#backups) ·
[Upgrade](#upgrade) · [Rollback](#rollback) · [Restore](#restore-after-losing-the-server) ·
[Undo a mistake](#undo-a-mistake-point-in-time-copy) · [Rotate secrets](#rotate-secrets) ·
[The server is down](#the-server-is-down) · [Everyday commands](#everyday-commands)

## First install

About an hour, most of it waiting for DNS.

1. **Rent the server.** 4 vCPU, 8 GB RAM, 80+ GB SSD, Ubuntu 24.04 LTS, at any provider. Add your SSH key when
   ordering; enable the provider's snapshot or backup option if it is cheap (a second safety net, not a replacement for the backups below).
2. **Bucket for backups** at a different provider than the server (if one provider fails you still have the other):
   Backblaze B2, Cloudflare R2, Hetzner/Scaleway Object Storage, AWS S3, Wasabi. Create a private bucket and an access
   key limited to that bucket. Optional but recommended: a lifecycle rule "delete objects older than 35 days" (a second
   guard behind the script's own 30-day clean-up) and object lock / versioning if the provider offers it.
3. **Backup key pair, on your computer** (never on the server):
   ```sh
   age-keygen -o cvecatcher-backup.age-identity.txt   # brew/apt install age; prints "Public key: age1..."
   ```
   Put the identity file in your password manager and print it. Without it no backup can be read.
4. **DNS:** A (and AAAA if the server has IPv6) records for `app.`, `api.` and `hooks.<your domain>`
   pointing at the server. Wait until `dig +short app.<domain>` shows the address.
5. **Prepare the server** (as root, once):
   ```sh
   apt-get update && apt-get -y upgrade && apt-get -y install unattended-upgrades git ufw
   ufw allow OpenSSH && ufw allow 80/tcp && ufw allow 443 && ufw --force enable
   sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && systemctl reload ssh
   fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile \
     && echo '/swapfile none swap sw 0 0' >> /etc/fstab        # cushion for memory peaks; limits keep apps in check
   # Docker Engine + compose plugin from Docker's apt repository: https://docs.docker.com/engine/install/ubuntu/
   ```
   Docker publishes ports past ufw; only Caddy publishes any (80, 443), which is what we want.
6. **Get the code:** `git clone https://github.com/harsh010ster/cvecatcher-oss /opt/cvecatcher && cd /opt/cvecatcher/deploy/prod`.
7. **Configure:**
   ```sh
   ./scripts/init-env.sh      # writes .env with generated passwords and keys, and tenant-routing.json
   nano .env                  # VC_DOMAIN, ACME_EMAIL, VC_EMAIL_*, sign-in, VC_SIGNUP_ALLOWED, BACKUP_*, monitoring
   ```
   Do [Register the sign-in apps and the mail provider](#register-the-sign-in-apps-and-the-mail-provider) first. A mail
   provider is required (sign-in links, invitations, alerts); an SMTP account you already have is enough, and then
   nothing else needs registering: people sign in with an e-mail link and connect Git hosts with an access token.
   The API refuses to start when a setting is missing and names every one (names only, never values).
   Set `VC_SIGNUP_ALLOWED` (for example `@example.com`) unless everyone on the internet may create an account here.
   One tenant behind your own OIDC issuer instead: `VC_HOSTED=0` and the `VC_OIDC_*` settings.
   Copy `VC_KMS_LOCAL_MASTER_KEY` into your password manager next to the backup identity: a backup restored without
   the master key that encrypted its tenant keys cannot decrypt tenant secrets.
8. **Start:**
   ```sh
   docker compose up -d --build --wait --wait-timeout 900   # first build ~10-15 min
   docker compose ps                                       # every service "healthy"
   ```
   Open `https://app.<domain>/status`: all services up, "backups: late" until the first backup.
9. **First backup and a restore drill,** now while there is nothing to lose:
   ```sh
   ./scripts/backup-now.sh first          # prints /backups/cvecatcher-...-first.tar.age; check the bucket
   ./scripts/restore.sh --list
   ```
   Do the full drill from [Restore](#restore-after-losing-the-server) once, on a second throw-away server, so you
   know it works before you need it.
10. **Monitoring:** [below](#monitoring). Then `./scripts/upgrade.sh` is how every later version arrives.

## Register the sign-in apps and the mail provider

For `VC_HOSTED=1` (the default). Every external service sends people or events back to one of three addresses; register
exactly these URLs (replace `<domain>` with `VC_DOMAIN`). Each value goes into `.env`, then `docker compose up -d`.
The settings reference is [apps/api/src/hosted/README.md](../../apps/api/src/hosted/README.md).

**Where each subdomain is used**

| Subdomain | Serves | Registered with |
|---|---|---|
| `https://app.<domain>` | the web app; `/connect/callback`; sign-in callbacks `/v1/auth/<provider>/callback` and the magic-link page `/sign-in/email` (the web app forwards `/v1` to the API, so the session cookie lands here) | sign-in apps, GitHub App and connect OAuth apps (callback) |
| `https://api.<domain>` | e-mail provider webhooks, `/email/unsubscribe` | mail provider |
| `https://hooks.<domain>` | Git host webhooks | GitHub App, GitLab/Bitbucket/Azure DevOps/Gitea webhooks |

**1. Sign-in apps** (at least one, or e-mail magic links only). Per provider: where to create it, the callback, the
scopes, the `.env` names. More detail per provider: [packages/accounts/README.md](../../packages/accounts/README.md).

| Provider | Create it at | Callback URL (register exactly) | Scopes | `.env` |
|---|---|---|---|---|
| GitHub | Settings → Developer settings → **OAuth Apps** (not the GitHub App) | `https://app.<domain>/v1/auth/github/callback` | `read:user user:email` | `VC_AUTH_GITHUB_CLIENT_ID`, `VC_AUTH_GITHUB_CLIENT_SECRET` |
| GitLab.com | User or group settings → Applications, confidential | `https://app.<domain>/v1/auth/gitlab/callback` | `openid profile email` | `VC_AUTH_GITLAB_CLIENT_ID`, `VC_AUTH_GITLAB_CLIENT_SECRET` |
| GitLab self-managed | that instance: Admin area → Applications, confidential | `https://app.<domain>/v1/auth/gitlab/callback` | `openid profile email` | `VC_AUTH_GITLAB_SELF_MANAGED_URL`, `…_CLIENT_ID`, `…_CLIENT_SECRET` |
| Bitbucket Cloud | Workspace settings → OAuth consumers, private | `https://app.<domain>/v1/auth/bitbucket/callback` | `account email` | `VC_AUTH_BITBUCKET_CLIENT_ID` (key), `VC_AUTH_BITBUCKET_CLIENT_SECRET` |
| Microsoft (Entra ID) | Entra admin center → App registrations, any directory + personal accounts, platform Web | `https://app.<domain>/v1/auth/microsoft/callback` | `openid profile email` | `VC_AUTH_MICROSOFT_CLIENT_ID`, `VC_AUTH_MICROSOFT_CLIENT_SECRET` (`VC_AUTH_MICROSOFT_TENANT`, default `common`) |
| Google | Cloud console → APIs & Services → Credentials → OAuth client ID, Web application; also the OAuth consent screen | `https://app.<domain>/v1/auth/google/callback` | `openid email profile` | `VC_AUTH_GOOGLE_CLIENT_ID`, `VC_AUTH_GOOGLE_CLIENT_SECRET` |
| E-mail magic links | nothing to register (needs the mail provider, step 3) | `https://app.<domain>/sign-in/email?token=…` (in the e-mail; the page signs in on a click, so link scanners cannot use the link) | | `VC_AUTH_EMAIL` (default on) |

**2. Connecting repositories.**
- **GitHub App** (one App does repository access and webhooks): GitHub → Settings → Developer settings → GitHub Apps → New.
  - Callback URL: `https://app.<domain>/connect/callback`. Leave *Request user authorization (OAuth) during
    installation* **unticked**, set *Setup URL* to the same callback and tick *Redirect on update*, so GitHub sends
    people back after installing or changing repositories. The callback then confirms the
    installation through GitHub's sign-in page, which needs the App's client id in the API's connect settings.
  - Webhook URL: `https://hooks.<domain>/webhooks/github`, secret: a new `openssl rand -hex 32` into `GITHUB_WEBHOOK_SECRET`.
  - Permissions and events: those in [github-app-manifest.json](github-app-manifest.json) (read-only):
    repository **Contents: read-only** and **Metadata: read-only**, organization **Members: read-only** (team ownership);
    event **push** (installation events are always sent). The API refuses to connect an installation that holds any
    write or admin permission (`VC_GITHUB_APP_READ_ONLY`, default on).
  - Only if you want fix pull requests (off by default): add Contents and Pull requests read and write, set
    `VC_GITHUB_APP_READ_ONLY=off`, and switch on `auto-fix` at `/admin/flags`.
  - `.env`: `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY` (generate a private key), `VC_GITHUB_APP_SLUG` (the name in
    its URL), `VC_GITHUB_APP_CLIENT_ID`, `VC_GITHUB_APP_CLIENT_SECRET`.
- **GitLab, Bitbucket, Azure DevOps, Gitea**: people can paste an access token in the web app, with nothing to register
  here. Or register one OAuth app each, with repository scopes, separate from the sign-in
  apps. Redirect/callback URL: `https://app.<domain>/connect/callback`. `.env`: `VC_CONNECT_<HOST>_CLIENT_ID`,
  `VC_CONNECT_<HOST>_CLIENT_SECRET` (the worker refreshes tokens with the same app). Their webhooks are created per
  connection by the product and point at `https://hooks.<domain>/webhooks/gitlab` (`bitbucket`, `azure-devops`, `gitea`).

**3. Mail provider** (one of them; `VC_EMAIL_PROVIDER`). Verify the sending domain at the provider (SPF, DKIM and a
DMARC record in your DNS) before the first sign-up, or magic links land in spam.

| Provider | `.env` | Bounce/complaint webhook (register exactly) |
|---|---|---|
| Postmark | `VC_POSTMARK_SERVER_TOKEN`, optional `VC_POSTMARK_MESSAGE_STREAM`; webhook Basic auth `user:password` in `VC_POSTMARK_WEBHOOK_BASIC_AUTH` | `https://<user>:<password>@api.<domain>/email/webhooks/postmark` (Postmark sends the Basic credentials from the URL; bounce + spam complaint) |
| Resend | `VC_RESEND_API_KEY`, webhook signing secret in `VC_RESEND_WEBHOOK_SECRET` | `https://api.<domain>/email/webhooks/resend` (`email.bounced`, `email.complained`) |
| Amazon SES | `VC_SES_REGION`, `VC_SES_ACCESS_KEY_ID`, `VC_SES_SECRET_ACCESS_KEY`, optional `VC_SES_CONFIGURATION_SET`; SNS topic ARNs in `VC_SES_SNS_TOPIC_ARNS` | SNS HTTPS subscription to `https://api.<domain>/email/webhooks/ses` |
| SMTP | `VC_SMTP_HOST`, `VC_SMTP_PORT`, `VC_SMTP_SECURE`, `VC_SMTP_USERNAME`, `VC_SMTP_PASSWORD` | none (no bounce feedback) |

Then `VC_EMAIL_FROM` (an address on the verified domain), optionally `VC_EMAIL_FROM_NAME` and `VC_EMAIL_REPLY_TO`, and
the name printed in every footer: `VC_EMAIL_COMPANY_NAME` (default `cvecatcher`), and optionally `VC_EMAIL_POSTAL_ADDRESS`
(without it the footer has no address line). Unsubscribe links
point at `https://api.<domain>/email/unsubscribe` (from api and worker alike); they are signed with
`VC_EMAIL_UNSUBSCRIBE_SECRETS`, generated by `init-env.sh`.

**4. Check.** `docker compose up -d && docker compose logs --tail 50 api`: the API logs which sign-in providers and mail
provider it found (names only). Sign in once with each provider and with a magic link.

## Operator access (flags and insights)
Set `VC_PLATFORM_ADMIN_EMAILS` in `.env` to your own sign-in address (comma-separated for more people), then
`docker compose up -d api`. Sign in at `https://app.<domain>` with that address: by GitHub when it reports the
address as verified, by Google, or by e-mail link. You then see `/admin/flags` and `/admin/insights`. Only verified
addresses count, the workspace role is unchanged, and each signed-in session that gets operator access is written to the
audit log of `VC_TENANT_ID` (`auth.platform_admin_granted`, without the address). To remove access, delete the address
and restart the API; sessions lose it within a minute. An operator OIDC issuer (`VC_OIDC_*` with a role map) still
works next to it.

## Monitoring

Two free services, ten minutes to set up, alerts by e-mail (or Telegram/Slack/SMS from the same services).

**Uptime checks: UptimeRobot (free: 50 monitors, 5-minute interval)** or Better Stack (free: 10 monitors, 3 min).
Create:

| Monitor | Type | URL | Alert when |
|---|---|---|---|
| Overall | Keyword | `https://app.<domain>/status/json` | keyword `"status":"ok"` **missing** |
| App | HTTP(s) | `https://app.<domain>/` | not 2xx |
| API | HTTP(s) | `https://api.<domain>/healthz` | not 2xx |
| Webhooks | HTTP(s) | `https://hooks.<domain>/healthz` | not 2xx |

UptimeRobot also warns ~2 weeks before a TLS certificate expires (Caddy renews them itself 30 days ahead; a warning
means renewal is failing: check `docker compose logs caddy`).

**Heartbeats: healthchecks.io (free: 20 checks).** Silence is the alarm, so it also catches "the whole server is gone".

| Check | Period / grace | Put its ping URL in `.env` as |
|---|---|---|
| cvecatcher backup | 1 day / 2 hours | `BACKUP_HEARTBEAT_URL` (pinged after each nightly backup; `/fail` on failure) |
| cvecatcher status | 1 minute / 10 minutes | `STATUS_HEARTBEAT_URL` (pinged every 30 s while everything is ok) |

Then `docker compose up -d backup status`.

**The status page** (`https://app.<domain>/status`, JSON at `/status/json`) shows each service's health check, the age
of the last good backup (late after 26 h) and disk use (warns at 85 %). It is public and shows nothing internal.
`down` = a service people use is failing; `degraded` = backups or disk need attention.

**Logs** go to Docker's json-file driver, rotated at 5 x 10 MB per container (`x-logging` in docker-compose.yml), so
they never fill the disk: `docker compose logs --since 1h <service>`. Apps log JSON without secrets, tokens or
personal data; Caddy's access log drops query strings, cookies and authorization headers.

## Backups

| What | Where | When | Kept |
|---|---|---|---|
| `pg_dump` of `cvecatcher`, `temporal`, `temporal_visibility` + roles, tar, age-encrypted | `backups` volume (last 3) and the S3 bucket | daily at `BACKUP_TIME` (UTC), before each upgrade, on demand | 30 days on S3 |
| WAL archive (every change, at least every 15 min) | `pg-wal-archive` volume | continuous | back to the oldest base backup |
| Base backup (`pg_basebackup`) | `pg-wal-archive` volume | weekly (Sunday) | last 2 |

Not backed up, on purpose: advisory data and the registry cache (rows of the `advisory.*` and `registry.*` tables:
public data the worker downloads again), caches and temp volumes, certificates (Caddy gets new ones).

- **Recovery point:** the server lost: up to 24 h (last nightly dump). A mistake on a healthy server: any moment
  since the oldest base backup ([Undo a mistake](#undo-a-mistake-point-in-time-copy)).
- **Recovery time:** measured 58 s for restore + start on the test stack (small database); add server setup (~30 min)
  and the advisory re-download.
- The server holds only the **public** age key: someone who takes the server cannot read old backups.
- Every month: `./scripts/restore.sh --list` and check the bucket; every quarter: a restore drill on a spare server.

## Upgrade

```sh
cd /opt/cvecatcher && git pull && cd deploy/prod
./scripts/upgrade.sh
```

It builds new images tagged with the git revision while the old ones keep serving, takes a `pre-upgrade` backup,
switches (`VC_IMAGE_TAG` in `.env`, history in `.deploy-history`) and waits up to 10 minutes for every health check.
It first adds any generated secret the new version needs to `.env` (`init-env.sh`, never changing existing values).
The one-shot `migrate` service runs the database migrations as the owner and refreshes the apps' database logins;
worker, API and webhook bridge start only after it exited successfully (`docker compose logs migrate` if not). Expect a
short gap (seconds) per service while containers are replaced. Read the release notes for new
`.env` variables first.

Third-party images (Postgres, Temporal, Caddy, Node) are pinned in docker-compose.yml: bump them deliberately in the
repository, one at a time. A Postgres **major** version change needs a dump and restore (`backup-now.sh`, new
volume, `restore.sh`), never just a new tag.

Clean old images now and then: `docker image ls 'cvecatcher-*'`, `docker image rm` all but the current and the
previous tag.

## Rollback

```sh
./scripts/rollback.sh
```

Switches back to the previous tag from `.deploy-history` (images are still on the server, nothing is rebuilt).
Migrations only move forward: if the old version fails against the migrated database, restore the `pre-upgrade`
backup too (it was taken right before the switch):

```sh
./scripts/restore.sh --list                                   # find cvecatcher-<time>-pre-upgrade.tar.age
./scripts/restore.sh ~/cvecatcher-backup.age-identity.txt cvecatcher-<time>-pre-upgrade.tar.age
```

Data written between the upgrade and the restore is lost; copy what matters first (see Undo a mistake).
Bring the identity file to the server only for the restore (`scp`), and delete it afterwards (`shred -u`).

## Restore after losing the server

1. Do [First install](#first-install) steps 1, 4 (point DNS at the new address), 5, 6 on a new server.
2. Restore `.env` from your password manager (or recreate it with `init-env.sh` and copy over at least
   `VC_KMS_LOCAL_MASTER_KEY`, the backup and sign-in settings). The database passwords may be new: the restore keeps
   the roles that the new server's init created.
3. Start Postgres only and restore the newest backup from S3:
   ```sh
   docker compose build
   scp you@laptop:cvecatcher-backup.age-identity.txt /root/id.txt     # or paste it into a file, chmod 600
   ./scripts/restore.sh /root/id.txt latest
   shred -u /root/id.txt
   ```
   `restore.sh` stops the apps, replaces the databases with the backup (checksums verified first), starts everything
   and waits for health. Tested end to end in `deploy/docker/tests/prod-stack.sh`.
4. The worker re-downloads advisory data on its schedules; findings, targets, settings and accounts are back
   immediately.

To restore an older backup: `./scripts/restore.sh --list`, then pass the file name instead of `latest`.

## Undo a mistake (point-in-time copy)

Someone deleted a workspace, a bad migration ran, rows were overwritten. Get a read-only copy of the database as it
was at a moment before the mistake, next to the live one:

```sh
./scripts/pitr.sh "2026-11-29 14:05:00+00"         # stays in the foreground; Ctrl-C ends it and deletes the copy
# in another shell, once its log says "pausing at the end of recovery":
docker exec vc-pitr psql -h localhost -p 5433 -U cvecatcher -d cvecatcher -c "SELECT ..."
docker exec vc-pitr pg_dump -h localhost -p 5433 -U cvecatcher -d cvecatcher -t <table> --data-only > rows.sql
```

Then put back what you need (`docker compose exec -T postgres psql -U cvecatcher -d cvecatcher < rows.sql`, after
reading it). To replace the whole live database instead, restore a nightly backup. Point-in-time copies need a base
backup older than the target (weekly; take one now with `docker compose exec backup basebackup.sh` before risky work).

## Rotate secrets

After any change to `.env`: `docker compose up -d` (recreates only the services whose settings changed).

| Secret | How |
|---|---|
| `POSTGRES_PASSWORD` | `docker compose exec postgres psql -U cvecatcher -c "ALTER ROLE cvecatcher PASSWORD '<new>'"`, set it in `.env`, `docker compose up -d` |
| `TEMPORAL_DB_PASSWORD` | same with `ALTER ROLE temporal ...` |
| `VC_DB_API_PASSWORD`, `VC_DB_WORKER_PASSWORD`, `VC_DB_BRIDGE_PASSWORD` | new value (`openssl rand -hex 24`, hex only) in `.env`, `docker compose up -d`: the migrate service sets it, then the app restarts with it |
| `VC_EMAIL_UNSUBSCRIBE_SECRETS` | `<new>,<old>` (new first: signs; both verify), `docker compose up -d`; drop `<old>` after a month |
| Sign-in app secrets (`VC_AUTH_*_SECRET`), connect apps (`VC_CONNECT_*_SECRET`, `VC_GITHUB_APP_CLIENT_SECRET`) | add a second secret at the provider, put it in `.env`, `docker compose up -d`, then delete the old one at the provider |
| Mail provider credentials (`VC_POSTMARK_*`, `VC_RESEND_*`, `VC_SES_*`, `VC_SMTP_PASSWORD`) | new credential at the provider, `.env`, `up -d`, send a magic link to yourself, then revoke the old one |
| `GITHUB_WEBHOOK_SECRET`, `SLACK_SIGNING_SECRET`, `REGISTRY_WEBHOOK_SECRET` | set the new one at the sender (GitHub App settings, ...) and in `.env` at the same time; deliveries in between fail and GitHub lets you redeliver them |
| `GITHUB_APP_PRIVATE_KEY`, API tokens (`GITHUB_TOKEN`, `NVD_API_KEY`, `ANTHROPIC_API_KEY`) | create the new key at the provider, put it in `.env`, `up -d`, check health, then revoke the old one |
| S3 key (`BACKUP_S3_*`) | new key at the provider, `.env`, `docker compose up -d backup`, `./scripts/backup-now.sh`, then delete the old key |
| Backup age key | new key pair on your computer, new public key in `BACKUP_AGE_RECIPIENT`, `up -d backup`; keep the OLD identity until its backups have expired (30 days) |
| Tenant data keys | rotated by the platform (`EnvelopeKms.rotate`); old versions stay readable |
| `VC_KMS_LOCAL_MASTER_KEY` | **not rotatable yet**: it wraps every tenant key and there is no re-wrap tool. If it leaked, treat the tenant secrets it protects as leaked and rotate those at their sources |
| TLS certificates | automatic (Caddy); to force: `docker compose restart caddy` |

## The server is down

Work down the list; stop at the first thing that explains it.

1. **Is it the server or the network?** Status page and every monitor down at once: open the provider's console.
   Server off or unreachable: restart it there; the stack starts by itself (`restart: unless-stopped`).
   Provider outage: wait, or [restore on a new server](#restore-after-losing-the-server) elsewhere if it lasts.
2. **SSH in.** `docker compose ps`: which service is not `healthy`? `docker compose logs --tail 200 <service>`.
3. **Disk full?** `df -h /`. Usual suspects: `docker system df` (old images: `docker image prune -a` keeps what is in
   use), `docker compose exec backup du -sh /backups /wal-archive` (WAL piles up if base backups fail: check
   `docker compose logs backup`). Never delete files inside the Postgres data volume by hand.
4. **Out of memory?** `dmesg -T | grep -i -E 'killed process|oom'`, `docker stats --no-stream`. A service that hits its
   limit restarts by itself; if one does so repeatedly, lower its work (`VC_WORKER_MAX_CONCURRENT_ACTIVITIES`) or move to a 16 GB server and raise the limits in docker-compose.yml.
5. **Postgres will not start?** `docker compose logs postgres`. Full disk (3.) is the usual cause. Corruption: restore
   (above).
6. **Certificates?** Browser warns: `docker compose logs caddy | grep -i -E 'error|acme'`. DNS must still point here
   and ports 80/443 must be open; Let's Encrypt rate limits clear within a week (switch to the staging CA in the
   Caddyfile while debugging).
7. **One app keeps restarting after an upgrade?** [Rollback](#rollback).
8. **Everything looks healthy but the app misbehaves?** `docker compose exec worker node -e "fetch('http://127.0.0.1:8080/readyz').then(r=>r.text()).then(console.log)"`
   shows which dependency the worker waits for; the Temporal UI (`docker compose --profile ops up -d temporal-ui`,
   then `ssh -L 8088:127.0.0.1:8088 <server>` and open http://localhost:8088) shows stuck or failing workflows.

## Everyday commands

```sh
docker compose ps                          # state and health of everything
docker compose logs -f --since 10m api     # follow one service
docker stats --no-stream                   # CPU and memory per container
./scripts/backup-now.sh                    # a backup now
./scripts/restore.sh --list                # backups on this server and on S3
docker compose restart <service>           # restart one service
docker compose down && docker compose up -d --wait   # restart everything (volumes are kept)
```

Never run `docker compose down -v`: `-v` deletes the database volume.
