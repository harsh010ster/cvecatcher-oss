# @cvecatcher/testkit

Hermetic, realistic test inputs for every package: fixture repos, recorded feed snapshots, mock Slack/GitHub servers,
Temporal test helpers and a fully wired fake world. No network, no Docker.

```ts
import { buildFakeWorld, createTestEnv, MockSlackServer, feedRecordings, repoFixture } from '@cvecatcher/testkit';
```

## Fixture repos (`fixtures/repos/*`, `repoFixture(key)`)

| key | what | expected finding |
|---|---|---|
| `node-lodash` | npm service, `lodash@4.17.20` (lockfile v3), calls `_.template` | CVE-2021-23337, team `checkout`, reachable, fix 4.17.21 |
| `python-requests` | pip-compile'd `requirements.txt`, `requests==2.25.0` + transitive pins | CVE-2023-32681, team `data`, fix 2.31.0 |
| `java-log4j` | Maven `pom.xml`, `log4j-core` 2.14.1 | CVE-2021-44228 (KEV), team `billing`, fix 2.15.0 |
| `monorepo` | `services/payments` and `services/search`, each with its own lockfile and `lodash@4.17.20`; `.github/CODEOWNERS` routes them to `@acme/payments` / `@acme/search` | two findings for the same CVE; only payments calls `_.template` |
| `go-negative` | `go.mod` requires `golang.org/x/text v0.3.7` and imports `x/text/language`, but never calls `ParseAcceptLanguage`/`MatchStrings` | CVE-2022-32149 (GO-2022-1059), team `growth`, **not reachable** |

Helpers: `readRepoFile`, `repoFiles`, `listRepoFiles`, `copyRepoFixture(key, dir)` (materialize a "checkout"),
`fixtureSbom(key)` (contract `Sbom`, deterministic asset ids), `fixtureCycloneDx(key)` (what `cdxgen` prints, for
`ScriptedCommandRunner`), `parseCodeowners`/`codeownersFor` (fixture-grade, last rule wins).
Each fixture's `expectedFindings` is the source of truth for end-to-end assertions.

## Feed snapshots (`fixtures/feeds/*`, see `SOURCES.md`)

Real payloads (downloaded 2026-11-28, trimmed, personal data removed) for CVE-2021-23337, CVE-2021-44228,
CVE-2023-32681, plus GO-2022-1059 and the malicious-package record `MAL-2025-25502`:
OSV (API + bucket `modified_id.csv`), GHSA REST, NVD CVE API 2.0, CISA KEV and FIRST EPSS (API JSON + daily CSV).

- Typed loaders: `loadOsv`, `loadGhsa`, `loadGhsaPage`, `loadNvd`, `loadKevCatalog`, `loadEpssApi`, `loadEpssCsv`, `loadOsvModifiedIds`.
- `feedRecordings()`: `"GET <real url>"` map for platform-core's `RecordedHttpClient` (`FEED_URLS` lists the URLs).
- `fixtureAdvisories()`: the same data normalized to contract `Advisory` (canonical CVE ids, merged sources, KEV/EPSS),
  `fixtureAdvisoriesFor('osv'|'ghsa'|'nvd')` per-source slices, `fixtureEnrichments('kev'|'epss')`.
  These are reference expectations; the advisory-plane feeds own the real normalization rules.

## Mock servers (`MockSlackServer`, `MockGitHubServer`)

`node:http` on `127.0.0.1:<random port>`; `await X.start(opts)`, `await server.close()` (or `await using`).
Every request lands in `.calls` with `Authorization` redacted and a `tokenFingerprint` (sha256 prefix) instead of the token.

- Slack: point the client at `slack.apiUrl` (`.../api/`). Implements `auth.test`, `chat.postMessage`, `chat.update`
  (edits in place: `slack.messages`, `messagesIn('#chan')`), `chat.postEphemeral`, `chat.getPermalink`,
  `conversations.info`, `usergroups.list`, `reactions.add`, `views.open`; JSON or form bodies; `not_authed` /
  `invalid_auth` / `unknown_method` like Slack. `failMethod('chat.postMessage', 'ratelimited')` returns 429 + `Retry-After`;
  `method(name, handler)` adds/overrides methods.
- GitHub: serves the fixture repos at their target refs (`acme/monorepo`, ...) by default: contents (base64 + git blob
  SHA, directory listings), repo, `teams` (from CODEOWNERS), create/get/merge PRs (405 when not mergeable), issue
  comments, labels, commit status / check runs (`setCommitStatus`), installation tokens. 401 without auth (configurable).
- Both: `route(method, '/path/:param/*rest', handler)` overrides, `failNext(method, pattern, response)`, `callsTo(pattern)`, `reset()`.

## Temporal helpers

- `createTestEnv()` wraps `TestWorkflowEnvironment.createTimeSkipping()`; `env.runWorker({ workflowsPath, activities }, fn)`
  runs a worker on a unique task queue for the duration of `fn`. The time-skipping server is a native binary: set
  `TEMPORAL_TEST_SERVER_PATH` for hermetic/air-gapped CI, otherwise the SDK downloads and caches it
  (`TEMPORAL_TEST_SERVER_DOWNLOAD_DIR`). Our own server test runs only when one of those is opted into
  (`TEMPORAL_TEST_SERVER_PATH` or `VC_TEMPORAL_DOWNLOAD=1`).
- `bundleWorkflows(path, { from: import.meta.url })` bundles workflow code once per process and teaches webpack that
  `./x.js` means `./x.ts` (this repo ships TypeScript sources with `.js` specifiers). Fully hermetic.

## `buildFakeWorld(opts)`

Every contracts fake wired together and seeded with the fixtures: tenant + entitlements, advisory store and per-source
`StaticAdvisoryFeed`s, targets + SBOMs, teams (`checkout`, `data`, `billing`, `platform`, `payments`, `search`,
`growth`, default `security-triage`), CODEOWNERS ownership source, ecosystem adapters with real registry version
lists and release notes, reachability analyzers, AI (redactor, provider, verdict cache, call log), Slack notifier,
Renovate remediator, reference auto-merge policy, fake GitHub client and VEX builder.

`world.activities` implements **every activity interface** in `contracts/temporal.ts` on top of those fakes, so a
workflow test can pass it straight to a worker; `world.activityCalls` records each call.

Reachability, in registration order:
1. `govulncheck` (go) and `osv-callanalysis` (npm): deterministic, grep the fixture source in the manifest's directory
   for calls to the advisory's `vulnerableSymbols` (search service and Go repo -> `not_affected`).
2. `ai-reachability`: redactor -> verdict cache -> fake provider -> call log (labelled `source: 'ai'`). Disabled with
   `aiProvider: 'disabled'`, which leaves maven/pypi findings at `needs_human`.

Options: `tenantId`, `now`, `products`, `repos`, `seed`, `aiProvider`, `aiRespond`, `autoMergePolicy`.

## Design decisions

- Determinism: fixed clock (`FIXTURE_NOW`), sorted outputs, deterministic ids/serials/timestamps; two builds produce
  byte-identical findings and VEX (tested).
- `LenientVersionScheme`: the contracts' `SimpleSemverScheme` throws on qualifiers that real advisories contain
  (`2.0-beta9`, `1.0.0.rc.1`, `v0.3.7`), so the world uses this fixture-grade scheme. Production schemes live in `matching`.
- Governance: fixtures contain no personal data (credits stripped; test enforces), mocks never record tokens.
