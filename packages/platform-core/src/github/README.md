# platform-core/github: GitHubAppClient

The one GitHub client every package uses. It implements the `GitHubClient` contract.

```ts
import { GitHubAppClient, SecretStoreInstallationLocator, FetchHttpClient, NodeCommandRunner } from '@cvecatcher/platform-core';

const github = new GitHubAppClient({
  appId: process.env.GITHUB_APP_ID!,
  privateKeyPem,                                  // from the secret manager; never logged
  http: new FetchHttpClient(),
  commands: new NodeCommandRunner(),
  installations: new SecretStoreInstallationLocator(secretStore), // reads "github.installation_id" per tenant
});

await github.readFile(ctx, 'acme/payments', '.github/CODEOWNERS', 'main'); // string | null
await github.listRepoTeams(ctx, 'acme/payments');                          // sorted by slug
await github.mergePullRequest(ctx, 'acme/payments', 7, 'squash');
const co = await github.checkout(ctx, 'acme/payments', 'main');           // shallow clone in a temp dir
try { /* analyze co.path */ } finally { await co.cleanup(); }
```

Design:
- **Auth:** an RS256 App JWT (`iat` back-dated 60s, 9-minute lifetime) mints installation tokens. Tokens are cached
  per installation until 5 minutes before `expires_at`, and concurrent requests share one in-flight mint.
- **Read-only tokens:** every mint sends `{"permissions": {"contents":"read","metadata":"read","members":"read"}}`
  (`READ_ONLY_TOKEN_PERMISSIONS`, `mintReadOnlyInstallationToken`, shared with `git/github.ts` GitHubHostClient); a 422
  (personal accounts cannot grant `members`) retries with `contents` + `metadata` read. No token we hold can write.
- **Where the installation is:** self-hosted: `SecretStoreInstallationLocator` (secret
  `github.installation_id`). Hosted: the installation is the workspace's GitHub App git connection, so use
  `new FirstInstallationLocator([new GitConnectionInstallationLocator(connections, contextFor), secretLocator])` (the
  worker's `githubInstallations()`); with the secret locator alone every hosted scan failed with
  `GitHubNotInstalledError`.
- **readFile:** contents API (base64). Files over 1 MB fall back to the raw git blob. Missing files and directories return `null`.
- **listRepoTeams:** paginated; `triage` and custom roles map to `pull` (the contract's permission set).
- **checkout:** `git init` + `fetch --depth 1 <ref>` + `checkout FETCH_HEAD` through the injected `CommandRunner`, so a
  branch, tag or commit sha all work. The token goes to git through `GIT_CONFIG_*` env (`http.extraheader`), never
  through argv or the remote URL. Repo names and refs are validated (no option injection). The temp dir is removed on
  failure and by `cleanup()` (idempotent). git's stderr is not logged.
- **Extras (not in the contract):** `installationToken(tenantId)`, `appJwt()`, `getPullRequest()` (used by webhook-bridge).
- The client does no policy checks: auto-merge rules (including "AI can never auto-merge") are enforced upstream by the Fix policy.

## Dependency files only (WP-73, contracts v0.6)

```ts
import { isDependencyFile } from '@cvecatcher/inventory';

const co = await github.checkoutFiles(ctx, 'acme/payments', 'main', isDependencyFile);
// co.path: temp dir with ONLY the matching files at their real paths; co.commit: the resolved sha
// co.files: [{ path, blobSha, size }] sorted by path; co.skipped: [{ path, reason }] (too-large | symlink | unsafe-path)
try { /* read co.path */ } finally { await co.cleanup(); }

await github.changedPaths(ctx, 'acme/payments', beforeSha, afterSha); // string[] | null
```

- **checkoutFiles (API path):** `GET commits/{ref}` (sha media type) -> `GET git/trees/{commit}?recursive=1` -> keep blobs
  whose path satisfies `match` -> `GET git/blobs/{sha}` (base64) for each DISTINCT sha with bounded concurrency (8),
  written straight to disk at every path with that sha. Each blob is verified against its git sha1. Nothing outside
  `match` is ever requested.
- **checkoutFiles (partial clone):** when the tree listing is truncated or more than `maxApiFiles` (300) files match:
  `git init` + `fetch --filter=blob:none --depth 1 --no-tags origin <commit>` (trees only) + `ls-tree -r -z` + ONE
  batched `fetch origin <blob ids>` of the matching blobs + `checkout <commit> -- <paths>` in batches of 200. The blob
  prefetch matters: a plain checkout fetches missing blobs lazily, one round trip each (47 files: 16 s vs 0.4 s).
  `GIT_DIR` lives in a separate temp dir that is deleted before returning, `GIT_LITERAL_PATHSPECS=1` makes every path
  literal, and the token reaches git exactly as in `checkout()` (env-based `http.extraheader`, never argv or URLs).
- **Path safety:** absolute paths, `.`/`..`/empty segments, backslashes, control characters and anything under `.git`
  are never written; symlinks (mode 120000) are written as nothing; submodules are ignored. Files are created with
  `wx` in a fresh directory, so nothing is ever followed or overwritten. Skipped matches are returned in `skipped` (the
  inventory turns them into coverage gaps), never dropped silently.
- **Caps:** `maxFileBytes` (20 MB, skip + report), `maxCheckoutBytes` (512 MB, fail).
- **changedPaths:** `GET compare/{base}...{head}?per_page=1` (file list only); includes the old path of renames.
  `null` (caller falls back to a full inventory) for an all-zero base or head, 404/422, a compare whose status is not
  `ahead`/`identical` (force push), or a capped file list (300).
- **Rate limits:** every REST call of an installation goes through `GitHubRateLimiter`: a token bucket (burst 60,
  15/s), a reserve of 100 requests of `x-ratelimit-remaining` (waits for `x-ratelimit-reset` below it), and
  403/429 with `retry-after` (or remaining 0) waits and retries up to 3 times. Waits longer than 15 minutes fail with
  `GitHubRateLimitError`. Tune with `rateLimit: { burst, perSecond, reserve, maxWaitMs }`.
- **Logs:** counts only (`files`, `blobs`, `bytes`, `skipped`, `via`), never paths, content, git stderr or tokens.
- **LocalCheckoutGitHubClient:** `new LocalCheckoutGitHubClient(repos, { commands })` adds `checkoutFiles` (committed
  content at `ref` via `git rev-parse` / `ls-tree -r -z` / `cat-file blob`, same path rules) and `changedPaths`
  (`git diff --name-only`, `null` unless `base` is an ancestor of `head`). Without `commands` both are absent, so the
  CLI keeps scanning the working tree through `checkout()`.
