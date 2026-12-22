# matching/src: notes per work package

The package overview is `../README.md` (outside WP-130's paths); this file holds the WP-130 additions.

## Confidence labels, Go assumed toolchain, OSV GIT ranges

**Confidence labels** (`confidence.ts`). Every match has one label, so an estimate is never shown as a fact:

| label | when | effect |
|---|---|---|
| `exact` | exact version in a range of a reviewed record | none |
| `unreviewed-source` | the matching range has `reviewed: false` (GitHub unreviewed advisory) | `capPriorityForConfidence` keeps it below critical (score 79, tier high) unless KEV or malicious |
| `assumed-toolchain` | Go `stdlib` with `versionStatus: 'range'` matched under `assumeGoToolchain` | shown with "go directive X; toolchain unknown" |
| `cpe-match` | `matchedBy: 'cpe'` | none |

Contracts v0.12 has no field for it, so `MatchReport.confidence` lists the non-exact candidates (sorted) and
`labelCandidates(candidates, advisories)` returns `LabelledMatchCandidate[]`. Contract-change request: `MatchCandidate.confidence`.

**Go stdlib with only a `go` directive** (`DefaultMatcherOptions.assumeGoToolchain`, off by default until the CLI and worker
opt in). Rule: the `go` directive is the minimum Go version that builds the module (Go >= 1.21 refuses older toolchains),
so the stdlib advisories that affect that minimum are reported, labelled `assumed-toolchain`, with the advisory's fix as
the fix. A `toolchain` line gives an exact version and no label. Other range-only Go modules are never matched this way.
The inventory gap stays: the user can still add a `toolchain` line to get an exact answer.

**OSV GIT ranges** (`git-ranges.ts`, `DefaultMatcherOptions.git`). A component pinned to a commit (`assetGitRef`: a
`pkg:github|gitlab|bitbucket` purl or a `vcs_url` / `download_url` qualifier, plus a full 40/64-hex commit as the version
or `vcs_url@<commit>`, optional `tag=` qualifier) is matched against the advisory's GIT ranges for the same repository
(`canonicalGitRepo`: https, lower case, no `.git`). The repository is the range's `repo` field (`GitVersionRange`, a
local extension until contracts carry it). Decisions, in order: `GitCommitOracle.affectedBy` (OSV commit query), the
entry's enumerated `versions` when the tag is known, then the events on the commit graph (`isAncestor`, Kleene logic; a
commit equal to an event needs no graph). Anything else is `MatchReport.gitUndecided` and, by default, not matched
(`git.undecided: 'match'` matches it). `collectCandidateAdvisories` also asks a store with `queryGitRepo` (the advisory
plane's `PgAdvisoryStore`) for each pinned repository.

**Distros** (`normalizeDistro`): SLES and openSUSE Leap are keyed by MAJOR.MINOR; Wolfi, Chainguard and openSUSE
Tumbleweed by one release, `rolling`. `distroFromQualifier` accepts names with `-` (`opensuse-leap-15.6`).
