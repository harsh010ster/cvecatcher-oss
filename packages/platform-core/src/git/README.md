# platform-core/git: Git hosts behind one client (WP-90, contracts v0.8)

`GitHostClient` for every provider in `GIT_PROVIDERS`, the `GitHostRegistry` and the Postgres `GitConnectionStore`.
Inventory, ownership, Fix and the connect flow call the same methods on every host.

```ts
import { createGitHostRegistry, PgGitConnectionStore, isGitCoverageGapError } from '@cvecatcher/platform-core'; // once the barrel exports ./git

const connections = new PgGitConnectionStore(db);
const git = createGitHostRegistry({
  http: new FetchHttpClient(), commands: new NodeCommandRunner(), secrets, connections,
  github: githubAppClient,                       // existing GitHubAppClient; omit and there is no github client
  oauth: { gitlab: { tokenUrl: 'https://gitlab.com/oauth/token', clientId, clientSecret } }, // for `oauth` connections
});

const client = git.forTarget(target);           // Target.provider (absent = github); host/connectionId bind the connection
try {
  const co = await client.checkoutFiles!(ctx, target.ref, 'main', isDependencyFile);
  try { /* read co.path */ } finally { await co.cleanup(); }
} catch (e) {
  if (isGitCoverageGapError(e)) { /* no connection / ambiguous / bad credential / unsupported host: record a coverage gap */ }
  else throw e;
}
```

## What works per provider

| | github | gitlab | bitbucket | azure-devops | gitea | generic |
|---|---|---|---|---|---|---|
| Hosts | github.com, GHES (App client's `apiBaseUrl`) | gitlab.com, self-managed (`host`) | Bitbucket Cloud | Services (dev.azure.com), Server via `host` | Gitea, Forgejo, Codeberg (`host`; default gitea.com) | any HTTPS/SSH URL |
| `repo` form | `owner/name` | `group/sub/name` | `workspace/slug` | `org/project/repo` | `owner/name` | clone URL, or path below `host` |
| readFile | contents API | files API | src API | items API | contents API | sparse fetch of the one file |
| checkoutFiles | App client (tree+blobs / partial clone) | tree + blobs | src listing + per-path fetch (no blob ids) | trees + blobs | trees + blobs | blob-less fetch + literal-path checkout |
| changedPaths | compare | merge_base + compare | merge-base + diffstat | diffs/commits (`commonCommit`) | compare both ways | — (callers fall back) |
| listRepos (`account`) | installation id (`app`) or user token | group path, `*` = memberships | workspace, `*` = memberships | organisation | org, `*` = user's repos | the one URL in `host` |
| listRepoTeams | repo teams | owning group (admin) + shared groups | group permissions (needs admin; else `[]`) | project teams (`push`) | org teams (`[]` for user repos) | `[]` |
| PRs | open (here), merge/get (App client) | merge requests (number = iid) | pull requests | pull requests (4000-char description cap) | pull requests | none |
| commitStatus | statuses + check runs | commit statuses | commit statuses | commit statuses | combined status | none |
| OAuth refresh | — (App tokens) | yes | yes (`clientAuth: 'basic'`) | yes (Entra ID, `scope`) | yes | — |

Bitbucket Data Center / Server is not supported (a different REST API); a `generic` connection reads it.

## Credentials and least-privilege scopes

A connection's secret lives in the SecretStore under `GitConnection.secretRef` as JSON (`{token}`, `{accessToken,
refreshToken, expiresAt}`, `{username, password}`, `{privateKey, knownHosts}`) or a bare token string. Refreshed OAuth
tokens are written back to the same secret. Scan only = read; "Fix on" = the write row as well.

| Provider | Scan (read) | Fix on (adds) |
|---|---|---|
| GitHub App | Contents: read, Metadata: read, Members: read (teams), Checks/Commit statuses: read | Contents: write, Pull requests: write |
| GitLab | `read_api` + `read_repository` (Reporter role) | `api` + `write_repository` (Developer; Maintainer to merge into protected branches) |
| Bitbucket | `repository`, `account` (team routing: `repository:admin` for group permissions, optional) | `repository:write`, `pullrequest:write` |
| Azure DevOps | `vso.code` (Code: read), `vso.project` (teams), `vso.code_status` | `vso.code_write` |
| Gitea / Forgejo | `read:repository`, `read:organization` | `write:repository` |
| generic | read-only deploy key or read token | n/a (read-only) |

## Design decisions
- **Connection resolution:** a target's `connectionId` wins (registry binds it); else the tenant's connections of that
  provider filtered by the target's `host`; one is used; several are narrowed by `account` = the repo's first segment;
  none is `GitConnectionMissingError`, several `GitConnectionAmbiguousError`. Both, plus `GitCredentialError` and
  `GitHostUnsupportedError`, are not retryable (`GIT_NON_RETRYABLE`) and are coverage gaps (`isGitCoverageGapError`).
- **Same caps and skips as GitHub** (`DEFAULT_MAX_FILE_BYTES`, `DEFAULT_MAX_CHECKOUT_BYTES`, `classifyEntry`,
  `writeRepoFile`): symlinks, unsafe paths and oversized files are reported in `skipped`, nothing outside `match` is
  requested, blobs are verified against their git sha1 where the host gives one, identical blobs are fetched once.
  More than `maxApiFiles` matches (or a truncated tree) switches every REST host to the partial-clone path.
- **Safety:** repo names, refs and file paths are validated before any request (no traversal, no option injection);
  pagination links must stay on the API origin (the token never leaves it); git gets credentials only through env
  (`http.extraheader`, `GIT_SSH_COMMAND` with a 0600 key file deleted after the call), `GIT_ALLOW_PROTOCOL=https:ssh`,
  `GIT_LITERAL_PATHSPECS=1`; generic URLs must be https/ssh, carry no credentials and (unless `allowPrivateHosts`) not
  point at loopback/private/link-local addresses. Logs carry counts and status codes, never tokens, URLs with
  credentials, paths of skipped content, file content or git stderr.
- **generic** never makes a full checkout in `checkoutFiles`/`readFile`; `checkout()` is the explicit depth-1 full
  checkout for `Target.vendoredScan`. The blob-less `fetch --filter=blob:none --depth 1` of one commit is the
  `clone --filter=blob:none --no-checkout --depth 1` the brief names, but also takes a commit sha; the literal-path
  checkout of the matching files is the sparse checkout (patterns would treat repository file names as globs).
- **GitHub** wraps `GitHubAppClient` unchanged; it adds `listRepos` (per installation, its own token cache keyed by the
  connection's installation id), `openPullRequest` and `commitStatus`, and validates `readFile` paths first.
- **GitConnectionStore:** table `git_connections` (RLS by tenant, `host` '' = public cloud, unique per
  tenant/provider/host/account). `routeByAccount` goes through `git_connection_route()`, a SECURITY DEFINER function
  owned by the BYPASSRLS role `vc_git_router` with SELECT on the five key columns only; it returns tenant id and
  connection id, and nothing when two workspaces connected the same account. `remove()` does not delete the secret.
- **Person-scoped connections and routing by repository:** GitLab, Gitea and Bitbucket connections made by
  OAuth or a personal token are scoped to a person ("every repo I can read"), so they are stored per user
  (`account = personalAccount(providerUserId)` = `user:<id>`; `*` from before WP-101 is recognised too,
  `isPersonalConnection`). Any number of workspaces, and people in one workspace, can connect the same host. Their
  webhooks name a repository, not one of our accounts: `routeByRepository(provider, repo, host?)` goes through
  `git_repo_route()` (platform_core_0800), a SECURITY DEFINER function owned by `vc_git_router` with SELECT on seven key
  columns of the inventory `targets` table only; it returns tenant id and target id of every ACTIVE repo target with that
  provider, host and ref (case-insensitive), nothing else. The caller verifies the delivery with each workspace's own
  secret before acting. `targets` is created by the inventory migrations, which run after platform_core's: on a fresh
  database call `ensureRepoRouteAccess(db)` once after `migrate()` (idempotent; it grants the columns and creates the
  lookup index); databases upgraded from an earlier release get the grant from the migration itself.
- **Keyed routing hash.** `routeByRepository` no longer sends the repository name to the database: it computes
  `HMAC-SHA256(routing key, lower(repo))` for the current and the previous routing-key version (`RepoRouteKey`,
  `kms/route-key.ts`) and calls `git_repo_route_hashed(provider, host, routes bytea[])` (platform_core_0920; SECURITY
  DEFINER, owner `vc_git_router`, ids only, EXECUTE for `vc_app`). Writers (`PgTargetRepository.upsert`, inventory)
  store the digest in `targets.ref_route` and the key version in `ref_route_version`. During the rollout the store also
  asks the old `git_repo_route(provider, host, repo)` for rows the rehash job has not reached (sha256 digest or
  plaintext ref) and merges the answers; once inventory_0990 drops that function, the store notices (`42883`) and stops
  asking. Options: `new PgGitConnectionStore(db, { routeKey })`, default `RepoRouteKey.for(db)` (the EnvelopeKms built
  on the same Db); `null` asks the legacy function only. `repoRoutesPending(db, version)` counts repo targets not on a
  version (`null`: not keyed at all) across workspaces, through `git_repo_route_pending` (a count only): the gate for
  `RepoRouteKey.rotate` and for the drop migration. `REPO_ROUTE_ACCESS_SQL` grants `ref`, `ref_route` and
  `ref_route_version` only while each column exists, so it works before and after the drop migration.

