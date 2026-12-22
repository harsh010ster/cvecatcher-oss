/**
 * The Detect activities on the golden corpus, independent of how the worker stores things.
 *
 * Each golden case's SBOM (exactly as the worker's inventory source produces it, before storage) and advisories (as
 * the worker's advisory store holds them) are loaded into the contract fakes, and createDetectActivities runs over
 * them with the real DefaultMatcher and DefaultScorer. Checked:
 *
 * 1. Store independence: candidates and priorities are byte-identical (canonicalJson) to the Postgres-backed worker
 *    run's (apps/worker/test/golden-parity-harness.ts).
 * 2. Order independence: the SBOM's components reversed and the advisories inserted in reverse order give
 *    byte-identical candidates and priorities; so do page sizes 7 and 500 (the paged path detectWorkflow uses).
 * 3. Coverage parity with the CLI given the inventory's own SBOM: detect's `detect.coverage_gaps` record equals the
 *    CLI's coverage, gap lines and typed gaps. This is the coverage leg of the worker parity test with F1 (the SBOM
 *    store dropping Sbom.coverageGaps / gaps) taken out, so it shows whether F1 is the only coverage divergence.
 *    By design the worker also checks CPE-only components (assessCoverage cpeMatching: true); no golden case has any,
 *    which the test asserts, so the comparison is exact.
 */
import { afterAll, describe, expect, it } from 'vitest';
import { canonicalJson, FactoryRegistry, type Advisory, type AiProvider, type AiProviderKey, type AuditEvent, type CoverageGap, type CoverageSummary, type MatchCandidate, type Priority, type Sbom, type TenantContext } from '@cvecatcher/contracts';
import {
  FakeDependencyTrackClient, FakeGitHubClient, FakeRedactor, InMemoryAdvisoryStore, InMemoryAiCallLog, InMemoryAuditLog, InMemoryFindingRepository,
  InMemorySbomRepository, InMemoryTargetRepository, InMemoryTenantRepository, InMemoryVerdictCache, RecordingLogger, fixedClock,
} from '@cvecatcher/contracts/fakes';
import { createDetectActivities, matchKey } from '../src/index.js';
import { goldenCases, prepareCase, removeCase, scanCase, GOLDEN_NOW, type PreparedCase } from '../../../apps/cli/test/determinism-golden.js';
import type { ScanResult } from '../../../apps/cli/src/scan.js';
import { runWorkerCase, type WorkerRun } from '../../../apps/worker/test/golden-parity-harness.js';

const cases = await goldenCases();
const prepared: PreparedCase[] = [];
afterAll(async () => { await Promise.all(prepared.map(removeCase)); });

interface DetectRun {
  candidates: MatchCandidate[];
  priorities: Priority[];
  coverage: { gaps: string[]; coverage: CoverageSummary; typedGaps: CoverageGap[] } | null;
}

/** createDetectActivities over the contract fakes, holding exactly `sbom` and `advisories` (inserted in that order). */
async function detectOver(w: WorkerRun, sbom: Sbom, advisories: readonly Advisory[], pageSize: number): Promise<DetectRun> {
  const tenantId = w.target.tenantId;
  const logger = new RecordingLogger();
  const ctx: TenantContext = { tenantId, region: 'eu', logger };
  const targets = new InMemoryTargetRepository();
  await targets.upsert(ctx, w.target);
  const sboms = new InMemorySbomRepository();
  await sboms.put(ctx, sbom);
  const store = new InMemoryAdvisoryStore();
  await store.upsert([...advisories]);
  const audit = new InMemoryAuditLog(fixedClock(GOLDEN_NOW));
  const detect = createDetectActivities({
    contextFor: async () => ctx, clock: fixedClock(GOLDEN_NOW), tenants: new InMemoryTenantRepository(), advisories: store, targets, sboms,
    findings: new InMemoryFindingRepository(), ownership: { resolve: async () => ({ teamId: 'security-triage', resolvedBy: 'default' as const, matchedRule: 'wp66: owner not compared' }) },
    reachability: [], aiProviders: new FactoryRegistry<AiProviderKey, AiProvider>('AiProvider'), redactor: new FakeRedactor(),
    verdictCache: new InMemoryVerdictCache(), aiCallLog: new InMemoryAiCallLog(), github: new FakeGitHubClient(),
    dependencyTrack: new FakeDependencyTrackClient(), audit,
  });
  const candidates: MatchCandidate[] = [];
  for (let after: string | null = null; ;) {
    const page = await detect.matchTargetPage(tenantId, w.target.id, 'all', { after, size: pageSize });
    candidates.push(...page.candidates);
    if (page.next === null) break;
    after = page.next;
  }
  const priorities: Priority[] = [];
  for (const c of candidates) priorities.push(await detect.scoreCandidate(tenantId, c));
  const events = (await audit.list(tenantId)).filter((e: AuditEvent) => e.action === 'detect.coverage_gaps');
  const data = events.at(-1)?.data as unknown as DetectRun['coverage'] | undefined;
  return { candidates, priorities, coverage: data ? { gaps: data.gaps, coverage: data.coverage, typedGaps: data.typedGaps } : null };
}

/** Candidates and priorities as one canonical text (the byte-level comparison). */
const canon = (r: Pick<DetectRun, 'candidates' | 'priorities'>) => canonicalJson({ candidates: r.candidates, priorities: r.priorities });

const runs = new Map<string, Promise<{ cli: ScanResult; worker: WorkerRun }>>();
function runBoth(name: string) {
  let r = runs.get(name);
  if (!r) {
    r = (async () => {
      const c = await prepareCase(name);
      prepared.push(c);
      return { cli: await scanCase(c), worker: await runWorkerCase(c) };
    })();
    runs.set(name, r);
  }
  return r;
}

describe('Detect activities on the golden corpus', () => {
  it('has cases', () => expect(cases.length).toBeGreaterThan(0));

  for (const name of cases) {
    it(`${name}: store- and order-independent candidates and priorities`, async () => {
      const { worker } = await runBoth(name);
      const base = await detectOver(worker, worker.sourceSbom, worker.advisories, 500);
      expect(base.candidates.length, 'the case has candidates').toBeGreaterThan(0);

      // 1. Same as the Postgres-backed worker run.
      const pg = { candidates: worker.candidates, priorities: worker.candidates.map((c) => worker.findings.find((f) => matchKey(f.candidate) === matchKey(c))!.priority) };
      expect(canon(base)).toBe(canon(pg));

      // 2. Reversed components and advisory insertion order; other page sizes.
      const reversedSbom: Sbom = { ...worker.sourceSbom, components: [...worker.sourceSbom.components].reverse() };
      const reversed = await detectOver(worker, reversedSbom, [...worker.advisories].reverse(), 500);
      expect(canon(reversed)).toBe(canon(base));
      for (const size of [7]) expect(canon(await detectOver(worker, worker.sourceSbom, worker.advisories, size)), `page size ${size}`).toBe(canon(base));
    }, 300_000);

    it(`${name}: coverage and gaps equal the CLI's, given the inventory's own SBOM`, async () => {
      const { cli, worker } = await runBoth(name);
      const cpeOnly = worker.sourceSbom.components.filter((c) => !!c.cpe || !!(c.vendor && c.product));
      expect(cpeOnly, 'no CPE-identified components (the one by-design coverage difference)').toEqual([]);
      const run = await detectOver(worker, worker.sourceSbom, worker.advisories, 500);
      const got = run.coverage ?? { gaps: [], coverage: null, typedGaps: [] };
      // Without a gap detect records nothing; the CLI's summary must then say everything was checked.
      const want = run.coverage ? { gaps: cli.coverageGaps, coverage: cli.coverage, typedGaps: cli.gaps } : { gaps: cli.coverageGaps, coverage: null, typedGaps: cli.gaps };
      expect(got).toEqual(want);
      if (!run.coverage) expect(cli.coverage.checked).toBe(cli.coverage.total);
    }, 300_000);
  }
});
