# @cvecatcher/accounts

Accounts and sign-in for the hosted product: users, linked sign-in identities, workspaces (tenants), members,
invites, our own sessions, and the sign-in flows (GitHub, GitLab, Bitbucket, Microsoft, Google, email magic link).
The HTTP side lives in `apps/api` (`src/auth/*`, `src/routes/auth.ts`, `src/routes/workspaces.ts`).

## What is here

| Export | Implements | Notes |
|---|---|---|
| `PgAccountsStore` | `AccountsStore` | plus `membership`, `issueInvite` (with token), `invites`, `getInvite`, `acceptInvite(..., token?)` |
| `JwtSessionIssuer` | `SessionIssuer` | plus `start` (access + refresh), `refresh` (rotation), `revoke`, `csrfToken` |
| `PgSessionStore` / `InMemorySessionStore` | | the revocation list, refresh tokens and pending magic links (`sessions` table) |
| `LoginFlow` | | OAuth authorization code + PKCE (S256) + state, sealed in a short-lived cookie |
| `githubProvider`, `gitlabProvider`, `bitbucketProvider`, `microsoftProvider`, `googleProvider`, `LoginProviderRegistry`, `loginProvidersFromEnv` | login providers | all HTTP through the injected `HttpClient`, no SDKs |
| `MagicLinkService` | | email sign-in, single use, 15 minutes, through the `Mailer` (template `magic-link`) |
| `ACCOUNTS_MIGRATIONS` | | `migrations/accounts_0001_accounts.sql` |

## Wiring (integrator)

```ts
const sessionStore = new PgSessionStore(db);
const accounts = new PgAccountsStore({ db, tenants: new PgTenantRepository(db), sessions: sessionStore });
const key = await loadOrCreateSessionKey(secrets, logger);                 // SecretStore: platform / accounts.session_signing_key
const sessions = new JwtSessionIssuer({ keys: [key], store: sessionStore });
const providers = loginProvidersFromEnv(process.env, new FetchHttpClient());
const loginFlow = new LoginFlow({ providers, secret: key.secret, callbackUrl: (p) => `${API_URL}/v1/auth/${p}/callback` });
const magicLinks = new MagicLinkService({ store: sessionStore, mailer, verifyUrl: `${APP_URL}/sign-in/email` }); // the web app's landing page; it POSTs the token
// apps/api:
authenticator = new SessionAuthenticator({ sessions, personalRefs, fallback: oidcAuthenticator, tenantId,
  publicRoutes: AUTH_PUBLIC_ROUTES, sessionScopedRoutes: [...AUTH_SESSION_ROUTES, ...WORKSPACE_SESSION_ROUTES] });
routes: ...authRoutes({ accounts, sessions, personalRefs, appUrl: APP_URL, tenants, loginFlow, providers, magicLinks }),
        ...workspaceRoutes({ accounts, sessions, personalRefs, appUrl: APP_URL, tenants, mailer, limitGuard })
```

Run `sessionStore.purge(now)` daily (expired magic links and sessions). Migrations: run `ACCOUNTS_MIGRATIONS` after
platform-core's (the migrator orders by `MIGRATION_PREFIX`).

## Provider setup

Callback URL for every provider: `https://<api host>/v1/auth/<provider>/callback`. Register exactly that URL. A
provider is enabled when both its id and secret are set. Secrets are read from the environment once and never logged.

| Provider | Where to create the app | Callback URL | Scopes | Environment |
|---|---|---|---|---|
| GitHub | Settings → Developer settings → **OAuth Apps** (not a GitHub App) | `…/v1/auth/github/callback` | `read:user user:email` | `VC_AUTH_GITHUB_CLIENT_ID`, `VC_AUTH_GITHUB_CLIENT_SECRET` |
| GitLab.com | User settings → Applications (or a group's applications), confidential | `…/v1/auth/gitlab/callback` | `openid profile email` | `VC_AUTH_GITLAB_CLIENT_ID`, `VC_AUTH_GITLAB_CLIENT_SECRET` |
| GitLab self-managed | Admin area → Applications on that instance, confidential | `…/v1/auth/gitlab/callback` | `openid profile email` | `VC_AUTH_GITLAB_SELF_MANAGED_URL` (https base URL), `VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_ID`, `VC_AUTH_GITLAB_SELF_MANAGED_CLIENT_SECRET` |
| Bitbucket Cloud | Workspace settings → OAuth consumers (mark it *private*, set the callback) | `…/v1/auth/bitbucket/callback` | `account email` | `VC_AUTH_BITBUCKET_CLIENT_ID` (key), `VC_AUTH_BITBUCKET_CLIENT_SECRET` |
| Microsoft (Entra ID, Azure DevOps) | Entra admin center → App registrations → New, *Accounts in any organizational directory and personal Microsoft accounts*, platform **Web**, add a client secret | `…/v1/auth/microsoft/callback` | `openid profile email` | `VC_AUTH_MICROSOFT_CLIENT_ID`, `VC_AUTH_MICROSOFT_CLIENT_SECRET`, optional `VC_AUTH_MICROSOFT_TENANT` (default `common`) |
| Google | Google Cloud console → APIs & Services → Credentials → OAuth client ID, type *Web application* | `…/v1/auth/google/callback` | `openid email profile` | `VC_AUTH_GOOGLE_CLIENT_ID`, `VC_AUTH_GOOGLE_CLIENT_SECRET` |
| Email | needs a `Mailer` with the `magic-link` template | `app.<domain>/sign-in/email` (in the email; POST `/v1/auth/email/verify`) | | none |

Sign-in with self-managed GitLab: `GET /v1/auth/gitlab/start?host=https://gitlab.example.com`. Only configured hosts
work; an arbitrary `host` is rejected (no SSRF, no phishing through our callback).

## Design decisions

- **Linking.** `signIn` looks up the identity (provider + host + provider's stable id) first. A new identity links to an
  existing user only when the provider says the email is verified AND the existing user's email is verified. Otherwise
  a new user is created. **Microsoft emails are never treated as verified**: in multi-tenant Entra any tenant admin can
  set a user's `email`, so trusting it would allow account takeover. GitHub `noreply` aliases are ignored.
- **Personal data.** The email address is stored once, in `users.email`; everything else references the user id.
  Invites hold the address of people without an account until accepted (then it is set to NULL); a magic link holds it
  for at most 15 minutes (cleared when used, purged after). Audit events use personal_refs ids, never the address.
- **Erasure (`eraseUser`).** Deletes identities, memberships, invites addressed to the person and all sessions/links,
  and anonymises the user row (kept, because ids are referenced from audit trails). Signing in again later creates a
  fresh account. Erasing the only owner leaves the workspace without an owner (the operator must reassign).
- **Tenancy.** `memberships`/`invites` have RLS by `app.tenant_id`. Reaching one person's memberships across
  workspaces, one invite by id, or invites to one email uses narrow transaction-local keys (`app.user_id`,
  `app.invite_id`, `app.email_hash`) in the same policies, so no admin connection is needed. `users`, `identities` and
  `sessions` are global and only reached through this package.
- **Sessions.** HS256 JWT (12 h) signed with a key from the SecretStore; several keys verify (rotation by `kid`).
  Every session is recorded, so sign-out, role changes and removals revoke immediately. Refresh tokens rotate on every
  use; presenting a rotated one is treated as theft and revokes every session of that person in that workspace.
- **Sign-up.** The first sign-in creates a workspace (tenant row via `TenantRepository`, region from the request,
  Detect only, AI disabled = Free plan) with the person as owner. WP-92 adds the trial and plan record.
- **Invites.** Accepting needs either the token from the invite link or a verified email equal to the invited address.
  A workspace always keeps at least one owner.
- **Rate limits** live in apps/api (per replica, in memory).
