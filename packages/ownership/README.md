# @cvecatcher/ownership

Routes every finding to the team that owns that code or vendor, never to a global channel.

Implements, from `@cvecatcher/contracts`:

| Contract | Implementation |
|---|---|
| `OwnershipSource` `codeowners` | `CodeownersSource` |
| `OwnershipSource` `ownership-yaml` | `OwnershipYamlSource` (+ `loadOwnershipConfig`) |
| `OwnershipSource` `github-teams` | `GitHubTeamsSource` |
| `OwnershipResolver` | `DefaultOwnershipResolver` |
| `TeamRepository` | `PgTeamRepository` (+ `syncTeamsFromConfig`) |

Migration: `migrations/ownership_0100_teams.sql` (table `teams`, RLS FORCE, granted to `vc_app`, at most one default team per tenant). The directory is exported as `OWNERSHIP_MIGRATIONS_DIR` for platform-core's `migrate()`.

## Usage

```ts
import {
  CodeownersSource, DefaultOwnershipResolver, GitHubTeamsSource, OwnershipYamlSource,
  PgTeamRepository, repoConfigProvider, syncTeamsFromConfig,
} from '@cvecatcher/ownership';

const config = repoConfigProvider({ github, repo: 'acme/cvecatcher-config' }); // reads ownership.yaml
const teams = new PgTeamRepository(db);
const resolver = new DefaultOwnershipResolver(
  [
    new CodeownersSource({ github, config }),
    new OwnershipYamlSource({ config }),
    new GitHubTeamsSource({ github, config }),
  ],
  teams,
);

const owner = await resolver.resolve(ctx, asset, target);
// { teamId: 'payments', resolvedBy: 'codeowners', matchedRule: 'CODEOWNERS:/services/payments/ @acme/payments' }

// When ownership.yaml changes (activity):
await syncTeamsFromConfig(ctx, teams, loadOwnershipConfig(yamlText));
```

`staticConfigProvider(config)` supplies a fixed config instead (tests, config loaded at worker start-up).

## Resolution order

First match wins, then the default. The resolver sorts sources into this fixed order whatever order they are passed in (a `FactoryRegistry` works too):

1. **CODEOWNERS**: `.github/CODEOWNERS`, then `CODEOWNERS`, then `docs/CODEOWNERS` (first one found, read with `GitHubClient.readFile` at `target.defaultBranch`). GitHub semantics: gitignore-style patterns, **last matching line wins**, matched against `asset.location.manifestPath`, so a monorepo resolves per service. Only `@org/team` owners route; the first team owner on the winning line is used. A winning line with only users/emails (or no owners) gives *no opinion*: people are personal data and are never routing targets.
2. `backstage-catalog`: reserved slot (not built in this WP); slots in here if registered.
3. **ownership.yaml** rules, in file order.
4. **GitHub teams**: a team with `admin` on the repo. With several admin teams, teams mapped in ownership.yaml win, then the alphabetically first slug (deterministic).
5. **Default**: `TeamRepository.defaultTeamId()`: the team flagged default (set from ownership.yaml `default` by `syncTeamsFromConfig`), else `security-triage`. Unowned findings are logged at info level so they can feed the weekly digest.

GitHub team handles map to team ids through a team's `github_team` (`org/slug` first, then a bare `slug`); otherwise the slug itself is the team id.

Errors from a source (e.g. GitHub unavailable, invalid ownership.yaml) are **not** swallowed: they propagate so the calling activity retries. Skipping a failing source would silently route the finding to a lower-precedence team.

## ownership.yaml schema

```yaml
version: 1                        # optional; only 1 is accepted
teams:
  payments: { slack: "#payments-sec", jira: PAY, linear: null, github_team: "acme/payments", notifyThreshold: medium }
  platform:
    name: Platform                # optional display name, default = id
    slack: "#platform-alerts"
    onCallSlackGroup: "@platform-oncall"
    department: engineering
    github_team: "@acme/platform"
  it-ops:
    channels: { servicenow: IT-OPS, msteams: it-ops }   # channels may also be nested
    department: it
rules:
  - match: { repo: "acme/payments-*" }
    team: payments
  - match: { image: "ghcr.io/acme/base-*" }
    team: platform
  - match: { vendor: "atlassian" }          # vendor products
    team: it-ops
  - match: { repo: "acme/monorepo", path: ["services/billing/**", "libs/billing/**"] }
    team: payments
default: security-triage          # nobody owns it -> security triages and assigns
```



**`teams.<id>`** (id: lower-case `[a-z0-9][a-z0-9._-]*`)

| Key | Type | Default | Notes |
|---|---|---|---|
| `slack`, `jira`, `linear`, `msteams`, `servicenow` | string \| null | unset | Channels. Inline or under `channels:`; setting the same one in both is an error. `null` = unset. |
| `name` | string | the id | |
| `notifyThreshold` | `critical` \| `high` \| `medium` \| `low` | `high` | Notify on AFFECTED findings at or above this tier. |
| `onCallSlackGroup` | string | unset | Mentioned for critical/KEV findings. |
| `department` | `engineering` \| `it` \| `security` \| `other` | unset | |
| `github_team` | `org/slug` or `slug` (`@` optional) | unset | Maps CODEOWNERS / GitHub-team handles to this team. Case-insensitive; must be unique. |

**`rules[]`**: `{ match, team }`, evaluated **in order, first match wins**. Every key in `match` must match (AND); a key may take one glob or a list of globs (OR).

| Match key | Compared with | Case |
|---|---|---|
| `repo` | `target.ref` of a `repo` target (`owner/name`) | sensitive |
| `image` | `target.ref` of an `image` target (`ghcr.io/org/img:tag`) | sensitive |
| `vendor` | `asset.vendor` | insensitive |
| `path` | `asset.location.manifestPath` | sensitive |
| `department` | `departmentOf(asset, target)` hook | insensitive |

Globs: `*` = anything except `/`, `?` = one character except `/`, `**` = anything including `/` (`**/` = zero or more directories).

**`default`**: team id for unowned assets.

Teams referenced by rules or `default` but not defined under `teams` are allowed (e.g. a team managed in the dashboard); `syncTeamsFromConfig` creates bare placeholders for them if missing and never overwrites an existing one.

Validation is strict: unknown keys, wrong types, duplicate YAML keys and duplicate `github_team`s are errors, and `OwnershipConfigError.issues` lists all of them at once.

## Design decisions

- **Deterministic.** Pure matching (`firstMatchingRule`, `matchCodeowners`), config normalized (teams sorted by id), explicit tie-breaks. Same input, same owner.
- **Teams, not people** (GDPR minimization). Individual CODEOWNERS entries are ignored and never logged; logs carry only team ids, target/asset ids and file line numbers.
- **The default team lives in the store** (`teams.is_default`, one per tenant), not in the yaml source, so the resolver contract stays the same as `OrderedOwnershipResolver`.
- **Sync never deletes teams.** Existing findings keep referencing them.
- **Caching.** CODEOWNERS files and repo-hosted ownership.yaml are cached per (tenant, repo, ref) for 5 minutes (`cacheTtlMs`, injectable `Clock`); failed loads are not cached.
- `department` rules need a `departmentOf` hook because neither `Asset` nor `Target` has a department yet (contract-change request).
