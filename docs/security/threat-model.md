# Threat model

The platform (`VC_HOSTED=1`) as `deploy/prod` runs it. The CLI has a smaller surface: it reads files on your machine and
downloads public advisory data.

## What is worth protecting

| Asset | Where it lives | Main controls |
|---|---|---|
| **Git host credentials** (GitHub App key and tokens, access tokens, deploy keys) | encrypted in Postgres; the App key in the server's environment | a key per workspace, never returned by any route, never logged |
| **Workspace data** (repository names, package lists, findings, decisions, members) | Postgres | row-level security on every table, the workspace comes from the session only, encryption |
| **Session signing keys** and other generated secrets | encrypted in Postgres | created on first start, can be rotated, never logged |
| **Master key** (`VC_KMS_LOCAL_MASTER_KEY`) | the server's environment only | never in the database or its backups |
| **Personal data** (sign-in address, provider user id) | accounts tables | pseudonymous everywhere else, export and deletion |

## Where attackers can reach it

| Boundary | Threats | Controls | Tested in |
|---|---|---|---|
| Internet to API | forged or stolen sessions, CSRF, reading another workspace, floods | `__Host-` cookie, signed sessions that can be revoked, CSRF header, a role check per route, audit entry or failure, rate limits, body caps, generic errors | `apps/api/test/security/` |
| Internet to web app | script injection, framing, path traversal | strict CSP, no framing, files served from one folder, fixed upstream | `apps/web/test/security/` |
| Internet to webhook bridge | forged or repeated deliveries, large bodies | signature per Git host compared in constant time, delivery ids, body cap | `apps/webhook-bridge/test/security/` |
| API and worker to Postgres | a query that forgets the workspace | forced row-level security; a separate database login per service (`deploy/prod/migrate/roles.mjs`) | `apps/api/test/security/idor.test.ts`, `deploy/docker/tests/prod-roles.test.mjs` |
| Worker to Git hosts and registries | hostile repository content, credentials leaking through redirects, requests into the internal network | dependency files only, size and depth caps, no shell, nothing executed, credentials dropped at another origin, private addresses refused | `apps/worker/test/security/`, `packages/platform-core/test/security/` |

## Who we defend against

- **A stranger on the internet**, including bots.
- **A signed-in member of another workspace** who knows or guesses ids.
- **A hostile repository**: its files are attacker-controlled input for the readers.
- **A forged webhook.**

Not covered: someone with access to the server or its environment, the hosting provider, and network-level denial of service.

## Decisions that carry weight

- The workspace comes from the signed-in session, never from the request (`apps/api/src/router.ts`).
- A changing request that writes no audit event fails with 500.
- Unexpected errors answer `internal error`; only the error's class name is logged.
- Request logs hold the route pattern, never the path, query or headers, because sign-in links carry tokens.

Known open points: [README.md](README.md#known-limits).
