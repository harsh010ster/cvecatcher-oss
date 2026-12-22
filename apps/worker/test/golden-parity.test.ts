/**
 * WP-66 parity: a dogfood number is a production number. Every golden case (apps/cli/test/golden) is run through the
 * CLI (`scan`, as apps/cli/test/golden.test.ts runs it) and through the worker's Detect path (golden-parity-harness.ts:
 * composeWorker on PGlite, CdxgenRepoSource as registries.ts configures it, PgAdvisoryStore loaded from the case's
 * OSV dumps, the real matcher and scorer, the detect activities in detectWorkflow's order). Compared:
 *
 * - inventory: component count and components per ecosystem;
 * - findings: one row per finding, `manifest | ecosystem | purl [transitive] | advisory | tier score [dev]`, as a
 *   multiset (sorted, duplicates kept);
 * - coverage: the CoverageSummary, and the gap lines and typed gaps.
 *
 * Normalised by design (and only these):
 * - Owner: the CLI resolves CODEOWNERS / ownership.yaml from the checkout against an in-memory team list; the worker
 *   from VC_OWNERSHIP_CONFIG_REPO and its Postgres teams. Not compared (the worker's findingId includes the team, so
 *   findings are first reduced to one per (advisory, asset) on both sides, which is what the CLI reports).
 * - CPE coverage: the worker matches CPE-only components (assessCoverage cpeMatching: true), the CLI does not
 *   (cpeMatching: false). Components carrying a CPE but no checkable ecosystem are therefore "checked" by the worker
 *   and a gap for the CLI. The test computes that difference from the worker's SBOM and requires it to be the only
 *   difference in coverage and gaps. (No golden case has such components today, so this is 0 everywhere.)
 * - No coverage record: detect writes `detect.coverage_gaps` only when there is a gap; then the CLI must report none.
 * - cdxgen sandbox: the worker runs cdxgen sandboxed, the CLI golden replay does not; the replay never runs cdxgen, so
 *   only the (ignored) env differs. See withCdxgenStub in the harness.
 *
 * Known divergences (bugs outside WP-66's paths) are `it.fails` with a pointer to the finding in the WP-66 PR
 * ("Out-of-scope findings"); when one is fixed, its it.fails starts failing: move the case out of the list.
 */
import { afterAll, describe, expect, it } from 'vitest';
import type { CoverageSummary, MatchCandidate, Priority } from '@cvecatcher/contracts';
import { matchKey } from '@cvecatcher/detect';
import { goldenCases, prepareCase, removeCase, scanCase, type PreparedCase } from '../../cli/test/determinism-golden.js';
import type { ScanFinding, ScanResult } from '../../cli/src/scan.js';
import { runWorkerCase, type WorkerRun } from './golden-parity-harness.js';

/**
 * F1 (https://github.com/acme/cvecatcher/pull/65, "Out-of-scope findings"): PgSbomRepository (packages/inventory/src/store.ts) does not persist
 * Sbom.coverageGaps / Sbom.gaps, so detect never sees the inventory's own gaps (Cargo git crates, Go stdlib without a
 * toolchain line). Cases whose inventory reports such gaps diverge in coverage.
 */
// F1 (the Postgres SBOM store dropped coverage gaps) is fixed by inventory_0301_sbom_meta: no known divergences.
const F1_INVENTORY_GAPS_DROPPED = new Set<string>();

const cases = await goldenCases();
const prepared: PreparedCase[] = [];
afterAll(async () => { await Promise.all(prepared.map(removeCase)); });

/** Each case runs once through both paths; the its below share the result. */
const runs = new Map<string, Promise<{ cli: ScanResult; worker: WorkerRun }>>();
function runBoth(name: string) {
  let r = runs.get(name);
  if (!r) {
    r = (async () => {
      const c = await prepareCase(name);
      prepared.push(c);
      const cli = await scanCase(c);
      const worker = await runWorkerCase(c);
      return { cli, worker };
    })();
    runs.set(name, r);
  }
  return r;
}

const sorted = (xs: string[]) => [...xs].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
const prio = (p: Priority) => `${p.tier} ${p.score}${p.factors.devOnly ? ' dev' : ''}`;

function cliRow(f: ScanFinding): string {
  return `${f.asset.manifestPath ?? ''} | ${f.asset.ecosystem ?? ''} | ${f.asset.purl ?? `${f.asset.name}@${f.asset.version}`}${f.asset.direct ? '' : ' transitive'} | ${f.advisoryId} | ${prio(f.priority)}`;
}
function workerRow(c: MatchCandidate, p: Priority): string {
  const a = c.asset;
  return `${a.location.manifestPath ?? ''} | ${a.ecosystem ?? ''} | ${a.purl ?? `${a.name}@${a.version}`}${a.location.direct ? '' : ' transitive'} | ${c.advisoryId} | ${prio(p)}`;
}

/** Worker findings reduced to one row per (advisory, asset) (the owner is not part of the comparison). */
function workerRows(w: WorkerRun): string[] {
  const byKey = new Map<string, string>();
  for (const f of w.findings) {
    const k = matchKey(f.candidate);
    if (!byKey.has(k)) byKey.set(k, workerRow(f.candidate, f.priority));
  }
  return sorted([...byKey.values()]);
}

function componentsByEcosystem(w: WorkerRun): Record<string, number> {
  const out: Record<string, number> = {};
  for (const c of w.sbom.components) out[c.ecosystem ?? 'unknown'] = (out[c.ecosystem ?? 'unknown'] ?? 0) + 1;
  return out;
}

/** Components the worker checks only through their CPE (no ecosystem the CLI checks): the by-design delta. */
function cpeOnlyChecked(w: WorkerRun, cli: ScanResult): number {
  const checkedByCli = new Set(Object.entries(cli.coverage.byEcosystem ?? {}).filter(([, v]) => v.checked > 0).map(([k]) => k));
  return w.sbom.components.filter((c) => (!!c.cpe || !!(c.vendor && c.product)) && !(c.ecosystem && checkedByCli.has(c.ecosystem))).length;
}

describe('CLI = worker parity on the golden corpus', () => {
  it('has cases', () => expect(cases.length).toBeGreaterThan(0));

  for (const name of cases) {
    it(`${name}: inventory and findings (purl, manifest, advisory, priority)`, async () => {
      const { cli, worker } = await runBoth(name);
      // Paging (the path detectWorkflow uses) returns exactly the unpaged contract activity's (advisory, asset) set.
      expect(worker.candidates.map(matchKey)).toEqual(sorted([...new Set(worker.unpaged.map(matchKey))]));
      expect({ components: worker.sbom.components.length, byEcosystem: componentsByEcosystem(worker) })
        .toEqual({ components: cli.components, byEcosystem: cli.componentsByEcosystem });
      const cliRows = sorted(cli.findings.map(cliRow));
      expect(cliRows.length, 'the case has findings').toBeGreaterThan(0);
      expect(workerRows(worker)).toEqual(cliRows);
    }, 300_000);

    const knownF1 = F1_INVENTORY_GAPS_DROPPED.has(name);
    // F1: see F1_INVENTORY_GAPS_DROPPED.
    (knownF1 ? it.fails : it)(`${name}: the stored SBOM keeps the inventory's coverage gaps${knownF1 ? ' [F1]' : ''}`, async () => {
      const { worker } = await runBoth(name);
      expect({ coverageGaps: worker.sbom.coverageGaps ?? [], gaps: worker.sbom.gaps ?? [] })
        .toEqual({ coverageGaps: worker.sourceSbom.coverageGaps ?? [], gaps: worker.sourceSbom.gaps ?? [] });
    }, 300_000);

    // F1: see F1_INVENTORY_GAPS_DROPPED.
    (knownF1 ? it.fails : it)(`${name}: coverage and gaps${knownF1 ? ' [F1]' : ''}`, async () => {
      const { cli, worker } = await runBoth(name);
      const cpeDelta = cpeOnlyChecked(worker, cli);
      if (!worker.coverageAudit) {
        expect(cli.coverageGaps, 'detect recorded no coverage gap, so the CLI must report none').toEqual([]);
        expect(cli.gaps).toEqual([]);
        expect(cli.coverage.checked + cpeDelta).toBe(cli.coverage.total);
        return;
      }
      const wc: CoverageSummary = worker.coverageAudit.coverage;
      expect(wc.total).toBe(cli.coverage.total);
      expect(wc.checked).toBe(cli.coverage.checked + cpeDelta);
      if (cpeDelta === 0) {
        expect(wc).toEqual(cli.coverage);
        expect(worker.coverageAudit.gaps).toEqual(cli.coverageGaps);
        expect(worker.coverageAudit.typedGaps).toEqual(cli.gaps);
      }
    }, 300_000);
  }
});
