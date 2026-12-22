# Multi-tenant start-up (`VC_HOSTED=1`)

`VC_HOSTED=1` makes `apps/api` start the multi-tenant product: its own sign-in, workspaces, Git connections, repositories,
triage and e-mail. Both Compose stacks (`deploy/local`, `deploy/prod`) use it. Everything is built from the environment
and the SecretStore (`compose.ts`). Without `VC_HOSTED` the API serves one tenant and accepts only tokens of your own
OIDC issuer.

```sh
VC_HOSTED=1 VC_COMPONENT=api VC_TENANT_ID=t-main VC_REGION=eu DATABASE_URL=postgres://… \
VC_KMS_MODE=local VC_KMS_LOCAL_MASTER_KEY=… VC_TEMPORAL_ADDRESS=temporal:7233 VC_TEMPORAL_NAMESPACE=cvecatcher \
VC_PUBLIC_API_URL=https://api.example.com VC_PUBLIC_APP_URL=https://app.example.com \
VC_EMAIL_PROVIDER=smtp VC_SMTP_HOST=smtp.example.com VC_EMAIL_FROM=cvecatcher@example.com \
node --import tsx src/main.ts
```

Start-up fails fast with ONE error listing every missing or invalid setting and every missing secret (names only, never
values). Migrations are the worker's job (`VC_MIGRATIONS`).

## Variables

Deployment variables (`VC_COMPONENT`, `VC_TENANT_ID`, `DATABASE_URL`, `VC_KMS_*`, `VC_TEMPORAL_*`, `PORT`) are
platform-core's `parseDeploymentConfig`. `VC_TENANT_ID` is the installation's own tenant: anonymous public actions
(sign-in start, magic-link requests) are audited there. `VC_TEMPORAL_NAMESPACE` is the one namespace; every tenant's
payloads are encrypted with that tenant's key.

| Variable | Default | Meaning |
|---|---|---|
| `VC_HOSTED` | off | `1`/`true` starts the multi-tenant product. |
| `VC_PUBLIC_API_URL` | required | Public origin of this API (https). Unsubscribe links, email webhooks `…/email/webhooks/<provider>`. |
| `VC_AUTH_CALLBACK_BASE_URL` | `VC_PUBLIC_APP_URL` | Origin of the OAuth callbacks `…/v1/auth/<provider>/callback` and of the magic-link page `…/sign-in/email?token=`. Must be the web app's origin (checked): the web server forwards `/v1`, so the session cookie lands where the web app reads it. |
| `VC_SIGNUP_ALLOWED` | everyone | Who may create an account: comma-separated addresses and `@domains` (`@example.com,sam@partner.example`). A domain does not match its subdomains. People with an account, an open invitation or an address in `VC_PLATFORM_ADMIN_EMAILS` always get in. |
| `VC_LIMITS` | none | Limits per workspace as JSON (packages/limits README), e.g. `{"privateRepos":50}`. Give the worker the same value. |
| `VC_ALLOW_PRIVATE_GIT_HOSTS` | off | `on` lets people connect Git servers on private network addresses. Off protects your internal network from requests made through this server. Give the worker the same value. |
| `VC_PLATFORM_ADMIN_EMAILS` | none | Comma-separated sign-in addresses. A session whose user has one of them, verified, also holds `platform-admin` (flags, insights, cross-tenant coverage/usage). Audited once per session in the installation's tenant (`auth.platform_admin_granted`). |
| `VC_INSIGHTS_KEY_SHA256` | none | Hex SHA-256 of a read-only key (`vcik_` + 43 base64url characters; two hashes comma-separated while rotating). `Authorization: Bearer <key>` opens `GET /v1/admin/insights` only, compared in constant time, rate-limited like sign-in, audited as `insights.read`. Malformed: start-up fails. |
| `VC_PUBLIC_APP_URL` | required | Public origin of the web app (https). Every browser redirect goes here; it is always an allowed CORS origin. |
| `VC_HOSTED_DEFAULT_REGION` | `eu` | Region of new workspaces when the sign-in request names none (`eu`, `us`). |
| `VC_TRUST_PROXY` | `false` | Use the last `X-Forwarded-For` entry for rate limits (only behind your own ingress). |
| `VC_API_CORS_ORIGINS`, `VC_API_MAX_BODY_BYTES` | none, 1 MiB | Extra origins; request body limit. |
| **Sign-in** | | A provider is on when its id AND secret are set; one half alone is an error. |
| `VC_AUTH_GITHUB_CLIENT_ID` / `_SECRET` | | GitHub OAuth App (see packages/accounts README for every provider's setup). |
| `VC_AUTH_GITLAB_CLIENT_ID` / `_SECRET` | | gitlab.com. |
| `VC_AUTH_GITLAB_SELF_MANAGED_URL`, `…_CLIENT_ID` / `_SECRET` | | One self-managed GitLab (URL required with the pair). |
| `VC_AUTH_BITBUCKET_CLIENT_ID` / `_SECRET` | | Bitbucket Cloud OAuth consumer. |
| `VC_AUTH_MICROSOFT_CLIENT_ID` / `_SECRET`, `VC_AUTH_MICROSOFT_TENANT` | `common` | Entra ID app. |
| `VC_AUTH_GOOGLE_CLIENT_ID` / `_SECRET` | | Google OAuth client. |
| `VC_AUTH_EMAIL` | `true` | Magic-link sign-in (needs the mailer). At least one sign-in method must be on. |
| `VC_SESSION_KEY_SECRETS` | `accounts.session_signing_key` | SecretStore names (platform tenant) of the session signing keys, comma-separated: the first signs, all verify (rotation: put the new key first, keep the old one until sessions expire). The default key is created on first start; other names must exist (`<kid>:<base64url of 32+ bytes>`). |
| **Email** | | Required: magic links, invitations, alerts. |
| `VC_EMAIL_PROVIDER` | required | `postmark`, `resend`, `ses` or `smtp`, with that provider's variables (`VC_POSTMARK_*`, `VC_RESEND_*`, `VC_SES_*`, `VC_SMTP_*`; see packages/notify/src/email/config.ts). |
| `VC_EMAIL_FROM`, `VC_EMAIL_FROM_NAME`, `VC_EMAIL_REPLY_TO` | from required | Sender. |
| **Connecting repos** | | |
| `VC_CONNECT_REDIRECT_URI` | `<app>/connect/callback` | The web page Git hosts send the browser back to. |
| `VC_CONNECT_STATE_SECRET` | secret, auto | HMAC key of the connect `state`, or SecretStore `platform/connections.state_secret` (created on first start). |
| `VC_GITHUB_APP_ID`, `VC_GITHUB_APP_SLUG`, `VC_GITHUB_APP_CLIENT_ID`, `VC_GITHUB_APP_CLIENT_SECRET` | all or none | The GitHub App. Enable "Request user authorization (OAuth) during installation": the callback's code proves the installation belongs to the person. |
| `VC_GITHUB_APP_PRIVATE_KEY` | secret | PEM, or SecretStore `platform/github.app_private_key`. Required with the App. |
| `VC_GITHUB_API_URL` | api.github.com | GitHub Enterprise Server API base (`https://ghe.example.com/api/v3`). |
| `VC_CONNECT_{GITLAB,BITBUCKET,AZURE_DEVOPS,GITEA}_CLIENT_ID` / `_SECRET` | | OAuth apps for connecting repos (separate from the sign-in apps: repository scopes). |
| **OIDC (optional)** | | |
| `VC_OIDC_*` | off | Set `VC_OIDC_ISSUER` (and audience) to also accept bring-your-own OIDC tokens (operator staff). |
| `VC_GITHUB_APP_READ_ONLY` | on | Refuse GitHub App installations that hold any write or admin permission (`app_not_read_only`). Set `off` only to open fix pull requests (`auto-fix`). |
| **Deletion** | | |
| `VC_ERASURE_PEPPER`, `VC_RECEIPT_SIGNING_KEY` | secret, auto | Keys behind deletion receipts. Created on first start; set them only to pin them (the worker must see the same values). |
| **Jobs** | | |
| `VC_HOSTED_JOBS` | `true` | Run the periodic jobs in this process. Idempotent; several replicas are safe. |
| `VC_SESSIONS_PURGE_INTERVAL_HOURS` | `24` | Expired sessions and magic links, and email idempotency keys older than 30 days. |

"secret" values: the environment wins (inject it from your secret manager); otherwise the SecretStore entry in tenant
`platform` is read. Nothing is logged except names. OAuth client secrets and mail-provider credentials are read from the
environment only, because the package parsers read them there.

## Feature flags

`VC_FLAG_<KEY>=on|off` sets what an untouched flag means (`VC_FLAG_COMPLY=off`); values an operator stores at
`/admin/flags`, for everyone or one workspace, win. Unknown names fail start-up. Set the same values on api and worker.

| Flag | Default | What it opens |
|---|---|---|
| `auto-fix` | off | Fix pull requests. Needs a GitHub App with write access (`VC_GITHUB_APP_READ_ONLY=off`). |
| `ai` | off | Sending dependency facts to the configured AI provider (`VC_AI_PROVIDER`). |
| `source-analysis` | off | Reading source code to check whether vulnerable code is reachable. |
| `comply` | on | `/v1/comply/*`, `/v1/sbom/*`, `/v1/reports/export`. |
| `slack`, `sso`, `email-digest` | on | Slack alerts, workspace SSO, digest mails. |
| `host-gitlab`, `host-bitbucket`, `host-azure-devops`, `host-gitea`, `host-generic` | on | Connecting that host; `host-generic` is a repository by URL. |
| `repo-upload` | on | Uploading a lockfile or SBOM. |
| `login-gitlab`, `login-bitbucket`, `login-microsoft`, `login-email`, `login-google` | on | That sign-in method, once it is configured. |

A switched-off route answers 404 `{ "error": "This feature is not available", "details": { "code": "feature_disabled", "flag": "<key>" } }`.
The gate wraps routes by method and path in compose, so route modules stay unaware of flags. Sign-in flags are global
(there is no workspace before sign-in). Every change is audited and kept in `feature_flag_changes`.

## What is wired

| Piece | Implementation |
|---|---|
| Accounts, sessions | `PgAccountsStore`, `PgSessionStore`, `JwtSessionIssuer` |
| Authentication | `SessionAuthenticator` with `allowAnyTenant` (the router serves the principal's workspace), optional OIDC fallback |
| Routes | `createRouter(deps, [...authRoutes, ...workspaceRoutes, …])`; connection, repo and triage routes are built in |
| Limits | `LimitsService` (packages/limits) over `VC_LIMITS`; adding more answers 409 `limit_reached` |
| Feature flags | `PgFeatureFlags` (defaults from `VC_FLAG_*`), `gateRoutes(…)` over every route, `flagRoutes` (`/v1/admin/flags`, platform-admin), `flags` in `GET /v1/me` |
| Git | `PgGitConnectionStore`, `createGitHostRegistry` (GitHub App via `ConnectionInstallationLocator`), `HostConnectExchanger`, `HttpGitUrlProbe` |
| Repos | first scan via `TemporalScanStarter` with the tenant's client |
| Triage | `PgTriageStore` |
| Email | `createMailer` over `PgEmailIdempotencyStore`, `PgUnsubscribeStore`, `PgDeliverabilityStore`; `GET|POST /email/unsubscribe`, `POST /email/webhooks/:provider` |
| Temporal | one client per tenant (`CachingTenantTemporal`), signals routed to the request's tenant |
| Data rights | `data-rights.ts`: workspace and account deletion, export, access log, receipts; public receipt key at `GET /v1/data/receipt-key`. The worker runs due deletions hourly |
| Jobs | sessions purge (daily), scan-done mails |

## Design decisions
- **No /codec here.** The codec server decrypts with one tenant's key and workspace owners hold `codec.use`.
- **Tenant of a workflow signal.** `WorkflowSignaler` has no tenant argument, so a per-request AsyncLocalStorage slot,
  filled by the authenticator, picks the tenant's Temporal client. Unauthenticated or anonymous: refused.
- **Email endpoints outside /v1.** The router authenticates every route it serves; unsubscribe links (token-signed)
  and provider webhooks (provider-signed) need no session. GET never changes anything (mail scanners follow links).
- **Sign-in across subdomains.** `app.<domain>` and `api.<domain>` are different hosts and the session cookie is `__Host-`
  (no `Domain`), so OAuth callbacks are on the web app's origin; its server forwards `/v1` with the 302 and `Set-Cookie`.
- **Scanner-safe magic link.** The e-mail links to the web app's `/sign-in/email?token=`. That page spends the token only
  on a click (a POST); opening the link, as mail scanners do, changes nothing.
- **Operator access.** `auth/platform-admin.ts` wraps the session authenticator. It needs a verified address, caches the
  lookup for 60 s and audits each elevated session once. The address is never logged or audited.
- **Rate limits through the web server.** The web server sends `X-Forwarded-For` to the API. With `VC_TRUST_PROXY` it passes
  on the ingress's header, otherwise it sends the socket address. Without this, every sign-in through the web app would
  share one rate-limit bucket.
