# Fix remediators

`Remediator` implementations that turn a `FixCandidate` into a reviewable GitHub PR using the
self-hosted Renovate CLI.

```ts
import { RenovateRemediator, BaseImageBumpRemediator, renderPrBody } from '@cvecatcher/fix';

const renovate = new RenovateRemediator({ runner, secrets });          // key: 'renovate'
const baseImage = new BaseImageBumpRemediator({ runner, secrets });    // key: 'base-image-bump'

const req = { ctx, finding, target, fix, context: renderPrBody(finding, fix, advisory) };
if (renovate.supports(req)) {
  const ref = await renovate.propose(req); // { kind: 'pr', id: '412', url, branch, aiAuthored: false, ... }
}
```

Options: `endpoint` (GHES API URL), `labels`, `tokenSecretName` (default `github.token`), `bin`
(default `renovate`), `version` (default `RENOVATE_VERSION`), `timeoutMs`, `cwd`, and `env` for
non-secret variables such as `HOME`.

## How a run works
1. Read the tenant's GitHub token from the `SecretStore`. A missing token throws `MissingSecretError` before anything runs.
2. Run `renovate --version`. If it differs from the pinned `RENOVATE_VERSION`, the run throws `RenovateVersionMismatchError`.
3. Run `renovate <owner/repo>` with `LOG_FORMAT=json`, `LOG_LEVEL=debug`, `RENOVATE_TOKEN`, and the generated config in
   `RENOVATE_CONFIG`. No config files are written, and the token exists only in the child's environment.
4. Parse the JSON log to find the PR. An explicit pull URL wins, then the `branches info extended` summary entry
   whose upgrade matches the dependency and target version, then `PR created` / `PR updated` records on a
   `cvecatcher/` branch. If no PR is found, or more than one, the run throws `RenovateRunError` instead of guessing.

## Generated config (pure, `buildPackageConfig` / `buildBaseImageConfig`)
- `onboarding: false`, `requireConfig: "optional"`, `branchPrefix: "cvecatcher/"`, no dependency dashboard,
  no Renovate automerge (merging is decided by the auto-merge policy), and vulnerability alerts and lock-file maintenance off.
- `enabledManagers` is set to the ecosystem's managers (`ECOSYSTEM_MANAGERS`), or `dockerfile` for base images.
  `includePaths` is limited to the finding's manifest.
- `packageRules`: first disable everything (`matchPackageNames: ["*"]`), then enable only this package with
  `allowedVersions: "/^<targetVersion>$/"`. The anchored regex works for every versioning scheme.
- `prBodyNotes`: the hidden marker `<!-- cvecatcher:finding=<id> -->` comes first (`parseFindingMarker` reverses it),
  followed by `req.context`. Braces are HTML-escaped because Renovate compiles notes as Handlebars.
- The base-image config adds `matchDatasources: ["docker"]` and `pinDigests: false`, and matches the Docker Hub
  name variants of the image (`node`, `library/node`, `docker.io/library/node`).

## `renderPrBody(finding, fix, advisory)`
Deterministic markdown with: the package and upgrade, priority, CVSS/EPSS/KEV, exposure, advisory links (NVD, GitHub, OSV
and the advisory's references, sorted and unique), the triage/VEX verdict with evidence, release risk, remaining
advisories, and a "🤖 AI-derived" label wherever the verdict or risk came from AI. Advisory text is untrusted, so
it is escaped (no HTML, no comment injection, no markdown links), and links must be http(s).

## Parent bumps, BOM bumps, relocations
`remediationChange(req)` says what the config changes:

| kind | when | Renovate rule |
|---|---|---|
| `upgrade` | direct dependency, no `fix.parent` | the package, `allowedVersions: /^fix.targetVersion$/` |
| `parent` | `fix.parent` set (transitive package, or a BOM-managed member) | `parent.name`, `allowedVersions: /^parent.targetVersion$/` |
| `replacement` | `fix.parent` set, `fixedVersions: []`, direct (relocation, see below) | the old artifact with `replacementName` / `replacementVersion` |

- The remediated rule uses `rangeStrategy: 'bump'`: the range floor becomes the target (`^2.1.0` -> `^4.1.12`). With
  'auto' a real PR wrote `^4.0.0`, which admits vulnerable releases. The lockfile may resolve a newer release of the
  same major; Watch only chooses targets for which that is safe ("target or newer").
- `ignorePaths`: Renovate's defaults plus `RenovateRunOptions.ignorePaths` (inventory excludes), minus any glob that
  matches the finding's own manifest.
- A non-zero Renovate exit with repository result `done` and a matching PR in the log returns the PR (warning logged):
  Renovate 45 exits 1 whenever it logged an error, even after creating the PR.
- A transitive finding **without** a parent is still unsupported (Watch could not find one direct dependency to bump).
- Relocations are POM-only: Renovate's maven manager can rename a dependency; the Gradle manager cannot, so a Gradle
  relocation stays FIX_AVAILABLE with the proposal recorded on the finding.
- **Relocation marker** (local convention until the contract has a field, TODO(contracts)): `fixedVersions: []` (no
  version of the old artifact fixes the advisory) plus `parent` naming the replacement.
- **Group PRs**: findings fixed by the same change produce the same config and therefore the same branch
  (`cvecatcher/<dep>-<version>`). `prBodyNotes` carries one marker per finding (`parseFindingMarkers` reads them all),
  sorted, so every member's run writes the same body. The grouping itself (highest target, shared body) happens in
  `activities/fix-activities.ts`.
- Version families need nothing here: Renovate groups dependencies that share a variable (`sharedVariableName`
  becomes the group name), and Watch makes every member's target the same aligned version.
- Acceptance (this repo, Renovate 45.3.2 `--platform=local --dry-run=full`): the vite/tinypool/@vitest/mocker group
  config yields one branch, `cvecatcher/vitest-4.1.12`, setting vitest to `^4.1.12` in the 22 workspace
  `package.json` files (the test fixture is ignored).

## Scope limits (see PR "open questions")
- Base-image bumps need a `repo` target. `Target.kind === 'image'` carries no source repository.

## Every Git host

`RenovateRemediator`, `BaseImageBumpRemediator`/`DockerfileBaseImageRemediator` and `LockfileEditRemediator` open
PRs on GitHub, GitLab, Bitbucket Cloud, Azure DevOps and Gitea, and set `RemediationRef.provider` to the host
(contracts v0.9). `generic` (read-only) targets are not supported.

```ts
const access: HostAccessResolver = async (req, provider) => {
  const { connection, credential } = await hostCredentials.forTarget(req.ctx, provider, req.target);
  return { token: secretOf(credential), host: connection.host, ...(credential.kind === 'basic' ? { username: credential.username } : {}),
    authorization: gitAuthorization(provider, credential) };
};
new RenovateRemediator({ runner, secrets, access });
new LockfileEditRemediator({ runner, http, secrets, access, git: gitHostRegistry });
```

- **Provider:** `opts.provider` if set, else `Target.provider` (absent = `github`). **Host:** `HostAccess.host`
  (the connection's), else `opts.host`, else `Target.host`, else the public cloud. GitHub keeps `endpoint` and
  `tokenSecretName`: its runs are byte-identical to before.
- **Credentials:** `opts.access` for non-GitHub hosts; without it the token is read from the `SecretStore` as
  `<provider>.token`. Renovate gets `RENOVATE_TOKEN`, or `RENOVATE_PASSWORD` + `config.username` for a Bitbucket app
  password. Lockfile edits send the credential only as git's `http.<origin>.extraheader` env, never in argv/URLs/errors.
- **Links:** `pullRequestUrl(provider, host, repo, n)` is the one place a PR URL is built:
  GitHub `/pull/N`, GitLab `/-/merge_requests/N`, Bitbucket `/pull-requests/N`, Azure DevOps
  `/{org}/{project}/_git/{repo}/pullrequest/N`, Gitea `/pulls/N`; self-managed bases may carry a path prefix.
  The Renovate log parser builds links with it and only accepts a logged URL that equals this repo's PR URL.
- **Azure DevOps:** Renovate is given `project/repo` (the organisation is in the endpoint); the link uses the full ref.
- **Bitbucket:** Cloud only; a `host` is ignored (Data Center uses another platform and URL shape).
- Lockfile edits on other hosts need `git` (a `GitHostRegistry`): the PR is opened with `GitHostClient.openPullRequest`.
