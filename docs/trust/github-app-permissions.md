# GitHub App permissions

You register your own GitHub App ([deploy/prod/README.md](../../deploy/prod/README.md)); nobody else holds its key. People
choose which repositories it can see and can remove it at any time (GitHub > Settings > Applications). Scanning then stops
at once, and the data of those repositories is deleted after 30 days unless they reconnect.

## Default: read-only

Register the App from [deploy/prod/github-app-manifest.json](../../deploy/prod/github-app-manifest.json). The API refuses an
installation that holds any write or admin permission (`VC_GITHUB_APP_READ_ONLY`, on by default). Every short-lived token is
requested with `contents: read`, `metadata: read` and `members: read` only (a personal account has no members permission), so
even an App with more access gives the code a token that cannot write.

| Permission | Access | Why |
|---|---|---|
| Metadata | read | mandatory for every GitHub App: repository names, default branch |
| Contents | read | list file names, then fetch dependency files (manifests, lockfiles, and the build, CI and container files that declare dependencies) and `CODEOWNERS`. Nothing else is fetched. Every file fetched is listed in the per-file access log, `GET /v1/data/access-log`; any other read is refused and listed as `denied`. |
| Members (organization) | read | map `CODEOWNERS` teams and the teams with access to a repository to your teams, for routing findings. Organizations only: a personal account has no teams and cannot grant it, so findings in its repositories go to the workspace's default team |

Webhook events: `push` (rescan when a dependency file changed: we look at the changed file names in the payload); GitHub always sends `installation` and
`installation_repositories`.

## Only for automatic fix pull requests

Switch on the `auto-fix` flag, set `VC_GITHUB_APP_READ_ONLY=off` and give the App:

| Permission | Access | Why |
|---|---|---|
| Contents | **write** | push a branch with the dependency upgrade |
| Pull requests | write | open the fix pull request |
| Checks / Commit statuses | read | see whether your CI passed on the fix pull request |

Webhook events added: `pull_request`, `check_suite`, `workflow_run`.

GitHub asks people to approve any permission change; nothing changes silently.
