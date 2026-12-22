# detect/crosscheck: the customer's own Dependabot alerts as a free oracle

Hosted only, **opt-in per workspace**, read-only. For each repo of an opted-in workspace we read its open Dependabot
alerts through our GitHub App and compare them with our findings for the same repo.

```ts
import { DependabotAlertsClient } from '@cvecatcher/platform-core';      // after the barrel export (PR: Integrator wiring)
import { PgCrosscheckStore, runCrosscheck, openFindingsOfTarget, crosscheckWeeklyReport, unconfirmedFindings } from '@cvecatcher/detect';

const store = new PgCrosscheckStore(db);                                  // detect_0300_crosscheck.sql
await store.setEnabled(ctx, true, now);                                   // the workspace setting (off by default)
const alerts = new DependabotAlertsClient({ http, tokens: githubAppClient }); // GitHubAppClient.installationToken()
await runCrosscheck(ctx, { store, alerts, findings: openFindingsOfTarget(findingRepo), clock }, { targetId, repo: 'acme/app', runId });
// -> { status: 'ok', counts: { both, onlyDependabot, onlyCvecatcher }, unconfirmed } | { status: 'not-permitted' | 'disabled' | 'not-found', ... }
//    | { status: 'skipped', reason: 'not-opted-in' } (no GitHub call at all)

const [latest] = await store.latest(ctx, { targetId });
unconfirmedFindings(latest.rows);  // extra findings for the customer, label "reported by GitHub, not yet confirmed by cvecatcher"

await crosscheckWeeklyReport(store, { until: weekEnd });  // platform learning loop: recall per ecosystem + top 20 miss clusters
```

## Design decisions

- **What is stored:** per row only (ecosystem, package, version, advisory id, manifest path, verdict) with verdict
  `both`, `only-dependabot` or `only-cvecatcher`. No alert body, summary, URL, dismissal comment, login or source.
  `version` is ours: Dependabot's alert carries a vulnerable *range*, not the installed version, so an only-Dependabot
  row takes the version from our inventory of the same manifest (directory first) and is `null` when we have no such
  package (that is itself the finding: we did not see the package).
- **Matching:** same ecosystem and package (PEP 503 for PyPI; case-insensitive for Composer and NuGet) and overlapping
  alias groups: our finding's id + aliases against the alert's GHSA + CVE identifiers, widened by an optional
  `aliasesOf` (the advisory plane's alias index), so CVE-x vs GHSA-y of one vulnerability is one `both` row. Paths are
  not part of the match (GitHub attributes an alert to one manifest, often the lockfile; we may attribute it to every
  workspace member). Several findings of one vulnerability (GHSA and CVE records) merge into one row.
- **Permission:** needs the GitHub App permission "Dependabot alerts: read". An installation without it gets
  `not-permitted` (recorded as a run with that status, no rows), never an exception; alerts switched off is
  `disabled`. Asking for the permission is up to whoever runs the installation.
- **Opt-in and erasure:** no settings row = off; `runCrosscheck` then makes no GitHub call. Opting out deletes every run
  and row of the workspace.
- **Customer view:** `unconfirmedFindings()` turns only-Dependabot rows into clearly labelled extra findings
  (`confidence: 'unconfirmed'`, `source: 'github-dependabot'`). They are not contract `Finding`s (no lifecycle, fix or
  owner).
- **Platform view (pseudonymous):** the only cross-tenant reads are two SECURITY DEFINER SQL functions owned by
  `vc_crosscheck_rollup` (BYPASSRLS, SELECT on the three tables only; `vc_app` may only EXECUTE). They use the latest
  `ok`/`truncated` run per target in the window of workspaces that are still opted in, return counts per ecosystem and
  only-Dependabot clusters by (ecosystem, package, advisory id, manifest **basename**) with workspace/repo counts, and
  drop every cell seen in fewer than 3 workspaces inside SQL (same floor as `@cvecatcher/telemetry`'s
  `MIN_WORKSPACES_PER_CELL`; `crosscheckWeeklyReport` never goes below it). No tenant, target or run id, version or
  directory leaves the database. Package names and advisory ids are public data (GitHub only alerts on packages in its
  public advisory database).
- **Weekly report shape:** `{ minWorkspaces, recallByEcosystem, topMissClusters, learningItems: [{ key, title, evidence,
  action }] }`.
- **Recall vs Dependabot** = both / (both + only-Dependabot). Rows only we report are counted (`onlyCvecatcher`), never
  subtracted: they are our advantage, not noise.
