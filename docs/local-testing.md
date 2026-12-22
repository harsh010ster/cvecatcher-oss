# Try the platform on your own computer

This guide runs the whole platform on your computer: sign in, connect a Git host, add repositories, read reports, act on
findings, and see every e-mail it sends. If you only want to scan one project, use the CLI instead ([README](../README.md)).

Nothing leaves your computer except what the platform itself fetches (public advisory data and the repositories you scan).
Every page is on `localhost` and cannot be opened from another device. E-mails are not sent to anyone: they are caught by
**Mailpit**, a mailbox in your browser.

| | You need | You can try |
|---|---|---|
| **Way 1** | Docker | everything, with an access token of GitLab, Bitbucket, Azure DevOps or Gitea, or any public Git address |
| **Way 2** | Way 1, plus two free registrations on GitHub | sign in with GitHub and connect GitHub repositories, private ones too |
| **Way 3** | Way 2, plus a free smee.io channel | rescans by themselves when you push to GitHub |

---

## Before you start (once)

1. **Docker Desktop.** Install it from <https://www.docker.com/products/docker-desktop/> (Mac: pick *Apple Silicon* or
   *Intel* to match *Apple menu > About This Mac*). Open it once and wait until it says *Docker Desktop is running*.
2. **Give Docker enough memory.** Docker Desktop > *Settings* > *Resources* > *Memory*: at least **6 GB** (4 GB
   works, but scans are slower). *Apply & restart*.
3. **Get the code.** Open the *Terminal* app, download the code and go into its folder:
   ```sh
   git clone https://github.com/harsh010ster/cvecatcher-oss
   cd cvecatcher-oss
   ```
   Every command below is typed in that folder.
4. **A browser:** Chrome, Edge or Firefox. (Safari may refuse the sign-in cookie on `http://localhost`; see
   *Troubleshooting*.)

**Windows:** use WSL 2. Install *Ubuntu* from the Microsoft Store, turn on Docker Desktop > *Settings* > *Resources* >
*WSL integration* for Ubuntu, then clone the project **inside** Ubuntu (for example in `~/code`, not under `/mnt/c`)
and type every command in the Ubuntu terminal. Open the `http://localhost:...` addresses in your normal Windows
browser; WSL forwards them.

**Linux:** Docker Engine with the compose plugin (`docker compose version` must work), and `openssl` and `curl`.

## Start, stop, start over

| What | Command | Notes |
|---|---|---|
| Start | `deploy/local/up.sh` | The first time it builds everything: **10 to 20 minutes**. Later starts take a minute or two. It prints the addresses to open when everything is ready. |
| Stop | `deploy/local/down.sh` | Everything you did is kept for the next start. |
| Start over | `deploy/local/reset.sh` | Deletes all local data (accounts, repositories, reports, e-mails). Asks first. Your settings file is kept. |
| Check it works | `deploy/local/smoke.sh` | Checks that every part answers and that an e-mail sign-in works. Ends with `SMOKE PASSED` or `SMOKE FAILED`. |

After you change something in the settings file, run `deploy/local/up.sh` again; it keeps your data.

The first start creates **`deploy/local/.env`**, your settings file, with random passwords already filled in. It stays on
your computer (Git ignores it).

**The addresses** (only on this computer):

| Address | What it is |
|---|---|
| <http://localhost:3000> | the web app: sign in, connect a Git host, your reports |
| <http://localhost:8025> | **Mailpit**: every e-mail the platform sends |
| <http://localhost:3005> | **demo**: the signed-in app with sample data, no sign-in needed |
| <http://localhost:8088> | Temporal UI: the background jobs, for the curious |
| <http://localhost:3001> | the API the web app talks to (`/healthz`) |
| <http://localhost:3004> | where webhooks arrive (way 3) |

To look around first, open the demo at <http://localhost:3005>. It runs on sample data, and nothing you do there touches the
real one on port 3000.

---

## Way 1: without registering anything

1. `deploy/local/up.sh` and wait for the list of addresses.
2. Open <http://localhost:3000>, choose **Sign in with email** and enter any address. Open <http://localhost:8025> (Mailpit),
   open the mail, follow the link and click **Sign in**. You now have your own workspace.
3. Add a repository, either:
   - **by address**: a public Git address such as `https://github.com/OWASP/NodeGoat`; or
   - **with a token**: choose *Connect another Git host*, pick GitLab, Bitbucket, Azure DevOps or Gitea, and paste an access
     token that may only read repositories.
4. The first scan after a fresh start takes a few minutes: the worker downloads public advisory data once. Later scans of a
   small repository take well under a minute.
5. Read the report, open a finding and decide on it (not affected, accept the risk, snooze, assign). Mails arrive in Mailpit.

A Git server on your own network (`https://gitlab.internal` or `https://10.0.0.5`): set `VC_ALLOW_PRIVATE_GIT_HOSTS=on` in
`deploy/local/.env` and run `up.sh` again.

---

## Way 2: with your own GitHub (and optionally Google)

You register two things on GitHub (both free, a few minutes each), then paste their ids into `deploy/local/.env`. Use exactly
the addresses below: GitHub sends you back to them after you sign in.

### 2a. A GitHub OAuth app (for signing in)

1. Open <https://github.com/settings/developers> > **OAuth Apps** > **New OAuth App** (not "GitHub Apps").
2. Fill in:

   | Field | Value |
   |---|---|
   | Application name | `cvecatcher local` |
   | Homepage URL | `http://localhost:3000` |
   | Application description | (empty) |
   | Authorization callback URL | `http://localhost:3000/v1/auth/github/callback` |
   | Enable Device Flow | leave unticked |

3. **Register application**. Copy the **Client ID**. Click **Generate a new client secret** and copy it right away
   (GitHub shows it once).
4. In `deploy/local/.env`:
   ```
   VC_AUTH_GITHUB_CLIENT_ID=<the Client ID>
   VC_AUTH_GITHUB_CLIENT_SECRET=<the client secret>
   ```

### 2b. A GitHub App (for connecting repositories)

1. Open <https://github.com/settings/apps> > **New GitHub App**.
2. Fill in:

   | Field | Value |
   |---|---|
   | GitHub App name | something unique, for example `cvecatcher-local-<your GitHub name>` |
   | Homepage URL | `http://localhost:3000` |
   | Callback URL | `http://localhost:3000/connect/callback` |
   | Expire user authorization tokens | leave ticked |
   | **Request user authorization (OAuth) during installation** | **tick it** (proves the installation is yours) |
   | Enable Device Flow | leave unticked |
   | Setup URL | (empty; greyed out once the box above is ticked) |
   | Webhook > Active | **untick it** for now (way 3 turns it on with a smee.io address) |
   | Webhook secret | leave empty for now (way 3) |

3. **Permissions**, *Repository permissions*: **Contents**: Read-only (**Metadata**: Read-only is always on).
   *Organization permissions*: **Members**: Read-only (it maps code owners to teams; only matters for organizations).
   Leave everything else at *No access*: cvecatcher refuses an App that can write.
4. **Subscribe to events** can only be ticked once the webhook is active (way 3).
5. *Where can this GitHub App be installed?* **Only on this account**. Then **Create GitHub App**.
6. On the App's page:
   - copy the **App ID** and the **Client ID**;
   - **Generate a new client secret** and copy it;
   - the **slug** is the last part of the App's public address `https://github.com/apps/<slug>`;
   - under **Private keys**, **Generate a private key**: a `.pem` file downloads. Move it to
     `deploy/local/github-app.pem` (exactly that name; it stays on your computer, git ignores it), for example
     `mv ~/Downloads/cvecatcher-local-*.private-key.pem deploy/local/github-app.pem`.
7. In `deploy/local/.env`:
   ```
   GITHUB_APP_ID=<App ID, a number>
   VC_GITHUB_APP_SLUG=<slug>
   VC_GITHUB_APP_CLIENT_ID=<Client ID, starts with Iv>
   VC_GITHUB_APP_CLIENT_SECRET=<client secret>
   ```

### 2c. Optional: a Google OAuth client (sign in with Google)

1. <https://console.cloud.google.com/> > create a project (any name) > **APIs & Services** > **OAuth consent screen**:
   *External*, app name `cvecatcher local`, your e-mail as support and developer contact; under **Test users** add
   the Google address you will sign in with. Save.
2. **APIs & Services** > **Credentials** > **Create credentials** > **OAuth client ID**:

   | Field | Value |
   |---|---|
   | Application type | Web application |
   | Name | `cvecatcher local` |
   | Authorised JavaScript origins | (none needed) |
   | Authorised redirect URIs | `http://localhost:3000/v1/auth/google/callback` |

3. **Create**, then copy the client ID and secret into `deploy/local/.env`:
   ```
   VC_AUTH_GOOGLE_CLIENT_ID=<...apps.googleusercontent.com>
   VC_AUTH_GOOGLE_CLIENT_SECRET=<GOCSPX-...>
   ```

### 2d. Try it

1. `deploy/local/up.sh` again (it picks up the new settings and keeps your data).
2. Open <http://localhost:3000> and **Sign in with GitHub** (or Google).
3. **Connect GitHub**: GitHub asks where to install your App; pick your account and *All repositories* or a few. You come back
   to the web app.
4. **Add repositories** from the list. Each gets a first scan; follow it in the web app or in the Temporal UI.
5. Changed something on GitHub? Use **Rescan now** on the repository, or set up way 3.

---

## Way 3 (optional): rescan on every push, via smee.io

GitHub cannot reach `localhost`, so a free relay forwards its webhooks to your computer.

1. Open <https://smee.io> > **Start a new channel**. Copy the channel address (`https://smee.io/<random>`).
   Anyone who has this address can read what GitHub sends through it (repository names, commit messages), so do
   not share it, and prefer test repositories.
2. Make a webhook secret: `openssl rand -hex 32` in the Terminal, copy the output.
3. GitHub App settings (<https://github.com/settings/apps> > your App > *General*): **Webhook** > tick **Active**,
   **Webhook URL** = the smee.io address, **Webhook secret** = the secret from step 2. Save. Then *Permissions &
   events* > **Subscribe to events**: Push. Save.
4. In `deploy/local/.env`:
   ```
   SMEE_URL=https://smee.io/<random>
   GITHUB_WEBHOOK_SECRET=<the secret from step 2>
   ```
5. `deploy/local/up.sh`. It now also starts the `smee` forwarder. Push a commit to a connected repository: a scan
   starts by itself (Temporal UI), and GitHub's App page > *Advanced* lists each delivery.

---

## How this differs from a server

| | Server (`deploy/prod`) | Your computer (`deploy/local`) |
|---|---|---|
| Programs | the same images | the same images, built from the same files |
| Addresses | `https://app.`, `api.`, `hooks.<domain>` | `http://localhost:3000`, `3001`, `3004` |
| E-mail | your mail provider or SMTP server | Mailpit, nothing leaves the computer |
| Backups, status page | yes | no |

## Troubleshooting

- **`Docker is not running`**: open Docker Desktop and wait for *running*, then run the command again.
- **`port is already allocated`**: another program uses one of 3000, 3001, 3004, 3005, 8025 or 8088. Quit it, then run
  `deploy/local/up.sh`.
- **The first start seems stuck**: the worker downloads advisory data on its first start; `up.sh` waits up to 15 minutes. To
  watch: `docker compose -f deploy/local/docker-compose.yml logs -f worker`.
- **Signing in loops back to the sign-in page**: use Chrome, Edge or Firefox. The sign-in cookie is marked *Secure*; these
  browsers accept that on `http://localhost`, Safari may not.
- **`redirect_uri` error at GitHub or Google**: the callback address registered there must match the tables above exactly
  (`http`, `localhost`, the port, no trailing `/`).
- **Connecting GitHub fails**: check that `deploy/local/github-app.pem` exists and the four `GITHUB_APP_*` / `VC_GITHUB_APP_*`
  values are filled in; `up.sh` warns when the key file is missing.
- **Scans fail with `rate limit`**: GitHub limits anonymous downloads per internet address. Put a GitHub token (no scopes
  needed: <https://github.com/settings/tokens>) into `GITHUB_TOKEN=` in `deploy/local/.env` and run `up.sh`.
- **Something else**: `deploy/local/smoke.sh` names the part that fails; `docker compose -f deploy/local/docker-compose.yml
  logs <part>` shows its log (`worker`, `api`, `web`, ...).

The images take about 4 GB of disk and the advisory data about 1 GB more. `reset.sh` frees the data; `docker image prune`
frees old images after updates.
