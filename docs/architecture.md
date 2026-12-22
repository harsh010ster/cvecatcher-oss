# Architecture

cvecatcher is a TypeScript monorepo. The same scanning packages run in two ways:

- **The CLI** (`apps/cli`) scans one checkout or image in a single process and writes a report. No server.
- **The platform** scans many repositories continuously and keeps the results. Five services, described below.

## The platform

```
browser ──> web ──/v1──> api ──────────> Postgres
                          │ starts scans     ▲
Git host ──> webhook-bridge ──> Temporal <── worker ──> Git hosts, package registries, OSV, NVD, KEV, EPSS
```

| Service | What it does |
|---|---|
| `apps/web` | The web app: static pages plus a small server that forwards `/v1` to the API. |
| `apps/api` | Sign-in, workspaces, connections, repositories, findings, decisions, reports, exports. |
| `apps/webhook-bridge` | Checks the signature of Git host, Slack and registry webhooks and turns them into workflow signals. |
| `apps/worker` | All background work: downloads advisories, scans repositories, matches, looks up fixes, sends mail. |
| Postgres, Temporal | The data, and the durable job engine. |

## How a scan works

1. **Inventory.** The worker lists a repository's file names and downloads only dependency files (manifests, lockfiles,
   Dockerfiles, workflows). Readers in `packages/ecosystems` and `packages/inventory` turn them into a list of packages with
   exact versions. A file nobody can read, or a version nobody can know, becomes a **coverage gap** in the report.
2. **Matching.** `packages/matching` compares each package version with the advisories in Postgres, using that
   ecosystem's own version rules. It is a pure function: same input, same answer.
3. **Priority.** CVSS severity, CISA KEV (known to be exploited), EPSS (likely to be exploited) and what you said about
   the repository (internet-facing, production) give one score.
4. **Fix.** `products/watch` asks the package registry for the smallest version that fixes the problem and has no other
   known vulnerability, and says which file and line to change.
5. **Owner.** `packages/ownership` picks the team: CODEOWNERS, a Backstage catalog, `ownership.yaml`, then Git host teams.
6. **Follow-up.** New advisories are matched every hour against the stored inventory, without fetching the repository
   again. A push rescans only when a dependency file changed.

## Products

The platform's features are grouped in four packages, each with its own workflows:

| Package | Question |
|---|---|
| `products/detect` | Are we affected? Advisory sync, inventory, matching, triage, the life of each finding |
| `products/watch` | Is there a fix, and which version? |
| `products/fix` | Open the pull request (Renovate, base-image bump). Off by default: it needs write access |
| `products/comply` | Evidence for audits: SBOM (CycloneDX, SPDX), VEX (OpenVEX, CycloneDX, CSAF), CSV and JSON exports |

## Rules the code keeps

- **Workflows are deterministic.** Everything with a side effect is a Temporal activity, so a restart continues where it
  stopped and nothing runs twice.
- **Rules before AI.** Matching, scoring and version choice are plain code. AI is off by default; when on, it can only
  comment on reachability and upgrade risk, its answers are labelled, and it can never merge anything.
- **One tenant per workspace.** Every table with workspace data has Postgres row-level security, and each workspace has its
  own encryption key ([trust/encryption.md](trust/encryption.md)).
- **No customer code is executed.** A sandbox for running a project's own
  build tool exists but is not connected yet ([security/resolver-sandbox.md](security/resolver-sandbox.md)).

## Where to change what

| You want to | Look at |
|---|---|
| Read a new lockfile format | `packages/ecosystems/src/<ecosystem>/`, then [support-matrix.md](support-matrix.md) |
| Add an advisory source | `packages/advisory-plane/src/feeds/` |
| Add a Git host | `packages/platform-core/src/git/`, `apps/webhook-bridge/src/hosts/` |
| Add a notification channel | `packages/notify/src/` |
| Change an API route | `apps/api/src/routes/` (every changing route must write an audit event) |
| Change shared types | `packages/contracts/src/` |

Why container base images are matched the way they are: [adr/0001](adr/0001-oci-base-image-advisories.md).
