import { describe, expect, it } from 'vitest';
import { findingId, type Finding, type MatchCandidate, type OpenVexDocument, type Sbom } from '@cvecatcher/contracts';
import { buildFakeWorld, fixtureSbom, type FakeWorld } from '@cvecatcher/testkit';
import { DefaultMatcher } from '@cvecatcher/matching';
import { advisoryQueries, coverageGapMessages, DEFAULT_MATCH_PAGE_SIZE, matchKey, pagedMatchTarget, uniqueByKey } from '../src/index.js';
import { detectActivitiesFor } from './helpers.js';

const T = 't-acme';
const aiAffected = () => ({ verdict: 'affected', confidence: 0.9, evidence: [{ kind: 'note', detail: 'JNDI lookup reachable from request logging' }] });

async function findingFor(world: FakeWorld, c: MatchCandidate, teamId: string, over: Partial<Finding> = {}): Promise<Finding> {
  const target = (await world.inventory.targets.get(world.ctx, c.asset.location.targetId))!;
  const f: Finding = {
    id: findingId(T, c.advisoryId, c.asset.id, teamId), tenantId: T, advisoryId: c.advisoryId, aliases: [], asset: c.asset,
    targetRef: target.ref, owner: { teamId, resolvedBy: 'codeowners', matchedRule: 'test' }, state: 'NEW',
    priority: { score: 50, tier: 'medium', factors: { kev: false, internetFacing: true, environment: 'prod', direct: true, malicious: false } },
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z', ...over,
  };
  await world.platform.findings.upsert(world.ctx, f);
  return f;
}

describe('matchTarget', () => {
  it('matches every fixture repo against all advisories (AdvisoryStore.query per asset) with the expected findings', async () => {
    const world = await buildFakeWorld();
    const { activities } = detectActivitiesFor(world);
    for (const repo of world.repos) {
      const got = await activities.matchTarget(T, repo.target.id, 'all');
      const key = (x: { advisoryId: string; packageName: string; manifestPath: string }) => `${x.advisoryId}|${x.packageName}|${x.manifestPath}`;
      expect(new Set(got.map((c) => key({ advisoryId: c.advisoryId, packageName: c.asset.name, manifestPath: c.asset.location.manifestPath ?? '' }))), repo.key)
        .toEqual(new Set(repo.expectedFindings.map(key)));
      for (const c of got) expect(c.tenantId).toBe(T);
    }
  });

  it('is deterministic and restricts to the given advisory ids (canonical or alias)', async () => {
    const world = await buildFakeWorld({ repos: ['monorepo', 'node-lodash'] });
    const { activities } = detectActivitiesFor(world);
    const a = await activities.matchTarget(T, 'tgt-monorepo', ['GHSA-35jh-r3h4-6jhm']);
    const b = await activities.matchTarget(T, 'tgt-monorepo', ['GHSA-35jh-r3h4-6jhm']);
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect(a.map((c) => c.advisoryId)).toEqual(['CVE-2021-23337', 'CVE-2021-23337']);
    expect(await activities.matchTarget(T, 'tgt-monorepo', ['CVE-2021-44228'])).toEqual([]);
  });

  it('returns nothing for a target without an SBOM', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'] });
    await world.inventory.targets.upsert(world.ctx, { ...world.repos[0]!.target, id: 'tgt-empty' });
    const { activities } = detectActivitiesFor(world);
    expect(await activities.matchTarget(T, 'tgt-empty', 'all')).toEqual([]);
  });

  it('builds ecosystem and CPE queries per asset', () => {
    const asset = fixtureSbom('node-lodash').components[0]!;
    expect(advisoryQueries(asset)).toEqual([{ ecosystem: 'npm', packageName: 'lodash' }]);
    expect(advisoryQueries({ ...asset, ecosystem: undefined, cpe: 'cpe:2.3:a:atlassian:confluence:7.0:*:*:*:*:*:*:*' } as never))
      .toEqual([{ cpeVendor: 'atlassian', cpeProduct: 'confluence' }]);
  });
});

describe('resolveOwner + scoreCandidate', () => {
  it('resolves CODEOWNERS per manifest path in a monorepo and scores with priorityFactors + DefaultScorer', async () => {
    const world = await buildFakeWorld({ repos: ['monorepo', 'java-log4j'] });
    const { activities } = detectActivitiesFor(world);
    const cands = await activities.matchTarget(T, 'tgt-monorepo', 'all');
    const owners = await Promise.all(cands.map((c) => activities.resolveOwner(T, c.asset, 'tgt-monorepo')));
    expect(owners.map((o) => o.teamId).sort()).toEqual(['payments', 'search']);
    expect(owners.every((o) => o.resolvedBy === 'codeowners')).toBe(true);

    const [log4j] = await activities.matchTarget(T, 'tgt-java-log4j', 'all');
    const p = await activities.scoreCandidate(T, log4j!);
    expect(p.factors).toMatchObject({ kev: true, internetFacing: true, environment: 'prod', direct: true, cvss: 10 });
    expect(p.tier).toBe('critical');
    expect(await activities.scoreCandidate(T, log4j!)).toEqual(p);
  });
});

describe('analyzeReachability', () => {
  it('runs the deterministic chain on a checkout at sbom.sourceRevision', async () => {
    const world = await buildFakeWorld({ repos: ['monorepo'] });
    const { activities, deps } = detectActivitiesFor(world);
    const cands = await activities.matchTarget(T, 'tgt-monorepo', 'all');
    const payments = cands.find((c) => c.asset.location.manifestPath?.startsWith('services/payments'))!;
    const search = cands.find((c) => c.asset.location.manifestPath?.startsWith('services/search'))!;
    const fp = await findingFor(world, payments, 'payments');
    const fs = await findingFor(world, search, 'search');

    const vp = await activities.analyzeReachability(T, fp.id);
    expect(vp).toMatchObject({ verdict: 'affected', source: 'deterministic', analyzer: 'osv-callanalysis' });
    const vs = await activities.analyzeReachability(T, fs.id);
    expect(vs).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', source: 'deterministic' });
    expect(deps.github.checkouts).toEqual([
      { repo: 'acme/monorepo', ref: world.repos[0]!.revision },
      { repo: 'acme/monorepo', ref: world.repos[0]!.revision },
    ]);
    expect(world.ai.provider.requests).toHaveLength(0);
  });

  it('falls back to the tenant AI provider (labelled source=ai, redacted, cached) when deterministic analyzers cannot decide', async () => {
    const world = await buildFakeWorld({ repos: ['java-log4j'], aiRespond: aiAffected });
    const { activities } = detectActivitiesFor(world);
    const [c] = await activities.matchTarget(T, 'tgt-java-log4j', 'all');
    const f = await findingFor(world, c!, 'billing');
    const v = await activities.analyzeReachability(T, f.id);
    expect(v).toMatchObject({ verdict: 'affected', source: 'ai', analyzer: 'ai-reachability', modelId: 'fake-model-1' });
    expect(world.ai.provider.requests).toHaveLength(1);
    expect((world.ai.provider.requests[0]!.input as { __redacted?: boolean }).__redacted).toBe(true);
    expect(world.ai.callLog.records.at(-1)).toMatchObject({ tenantId: T, purpose: 'reachability', findingId: f.id, cacheHit: false });

    // Same input again: served from the verdict cache, no second provider call.
    const again = await activities.analyzeReachability(T, f.id);
    expect(again).toEqual(v);
    expect(world.ai.provider.requests).toHaveLength(1);
  });

  it('skips AI when the tenant disabled it or the monthly budget is spent (-> presence-based affected, contracts v0.3)', async () => {
    const off = await buildFakeWorld({ repos: ['java-log4j'], aiProvider: 'disabled' });
    const a = detectActivitiesFor(off).activities;
    const [c1] = await a.matchTarget(T, 'tgt-java-log4j', 'all');
    expect(await a.analyzeReachability(T, (await findingFor(off, c1!, 'billing')).id)).toMatchObject({ verdict: 'affected', analyzer: 'presence' });
    expect(off.ai.provider.requests).toHaveLength(0);

    const broke = await buildFakeWorld({ repos: ['java-log4j'], aiRespond: aiAffected });
    await broke.platform.tenants.upsert({ ...broke.tenant, aiTokenBudget: 50 });
    await broke.ai.callLog.record({ tenantId: T, purpose: 'reachability', provider: 'anthropic-api', modelId: 'm', promptVersion: 'p', promptHash: 'h', inputHash: 'i', inputTokens: 40, outputTokens: 20, cacheHit: false, at: broke.clock.now().toISOString() });
    const b = detectActivitiesFor(broke).activities;
    const [c2] = await b.matchTarget(T, 'tgt-java-log4j', 'all');
    expect(await b.analyzeReachability(T, (await findingFor(broke, c2!, 'billing')).id)).toMatchObject({ verdict: 'affected', analyzer: 'presence' });
    expect(broke.ai.provider.requests).toHaveLength(0);
  });

  it('never checks out source when the workspace has not opted in (hosted: dependency files only)', async () => {
    const world = await buildFakeWorld({ repos: ['monorepo'] });
    const asked: string[] = [];
    const { activities, deps } = detectActivitiesFor(world, { sourceCheckout: async (t) => { asked.push(t); return false; } });
    const cands = await activities.matchTarget(T, 'tgt-monorepo', 'all');
    const f = await findingFor(world, cands.find((c) => c.asset.location.manifestPath?.startsWith('services/search'))!, 'search');
    await activities.analyzeReachability(T, f.id);
    expect(deps.github.checkouts).toEqual([]); // no source copy at all
    expect(asked).toEqual([T]);

    const optedIn = detectActivitiesFor(world, { sourceCheckout: async () => true });
    await optedIn.activities.analyzeReachability(T, f.id);
    expect(optedIn.deps.github.checkouts).toHaveLength(1);
  });

  it('still answers (presence-based affected) when the checkout fails', async () => {
    const world = await buildFakeWorld({ repos: ['java-log4j'], aiRespond: aiAffected });
    const { activities, deps } = detectActivitiesFor(world);
    deps.github.checkout = async () => { throw new Error('boom'); };
    const [c] = await activities.matchTarget(T, 'tgt-java-log4j', 'all');
    const v = await activities.analyzeReachability(T, (await findingFor(world, c!, 'billing')).id);
    expect(v.verdict).toBe('affected');
    expect(world.ai.provider.requests).toHaveLength(0);
  });

  it('throws FindingNotFoundError for an unknown finding (non-retryable)', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'] });
    await expect(detectActivitiesFor(world).activities.analyzeReachability(T, 'finding:nope')).rejects.toMatchObject({ name: 'FindingNotFoundError' });
  });
});

describe('pushVex', () => {
  it('pushes a byte-stable OpenVEX statement for the finding at the SBOM revision', async () => {
    const world = await buildFakeWorld({ repos: ['go-negative'] });
    const { activities, deps } = detectActivitiesFor(world);
    const [c] = await activities.matchTarget(T, 'tgt-go-negative', 'all');
    const f = await findingFor(world, c!, 'growth', {
      state: 'NOT_AFFECTED', updatedAt: '2026-01-02T00:00:00.000Z',
      verdict: { verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', confidence: 1, evidence: [], source: 'deterministic', analyzer: 'govulncheck', inputHash: 'x' },
    });
    await activities.pushVex(T, f.id);
    await activities.pushVex(T, f.id);
    expect(deps.dependencyTrack.vex).toHaveLength(2);
    expect(deps.dependencyTrack.vex[0]).toEqual(deps.dependencyTrack.vex[1]);
    const push = deps.dependencyTrack.vex[0]!;
    expect(push).toMatchObject({ target: 'tgt-go-negative', sourceRevision: world.repos[0]!.revision });
    const doc = JSON.parse(push.json) as OpenVexDocument;
    expect(doc.author).toBe('cvecatcher');
    expect(doc.timestamp).toBe('2026-01-02T00:00:00.000Z');
    expect(doc.statements).toHaveLength(1);
    expect(doc.statements[0]).toMatchObject({ status: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', vulnerability: { name: c!.advisoryId } });
  });
});

/** Stores `over` on top of the target's latest SBOM as a newer SBOM (latest() orders by generatedAt). */
async function putNewer(world: FakeWorld, targetId: string, over: Partial<Sbom>): Promise<Sbom> {
  const prev = (await world.inventory.sboms.latest(world.ctx, targetId))!;
  const sbom = { ...prev, ...over, generatedAt: new Date(Date.parse(prev.generatedAt) + 60_000).toISOString() };
  await world.inventory.sboms.put(world.ctx, sbom);
  return prev;
}

describe('matchTargetPage (matchTarget results reached ~800 KB)', () => {
  /** Monorepo target with its two candidates plus copies of the lodash asset under more manifests (more candidates). */
  async function bigWorld() {
    const world = await buildFakeWorld({ repos: ['monorepo'] });
    const sbom = (await world.inventory.sboms.latest(world.ctx, 'tgt-monorepo'))!;
    const lodash = sbom.components.find((c) => c.name === 'lodash')!;
    const extra = Array.from({ length: 7 }, (_, i) => ({ ...lodash, id: `copy-${i}`, location: { ...lodash.location, manifestPath: `apps/a${i}/package.json` } }));
    await putNewer(world, 'tgt-monorepo', { id: `${sbom.id}-big`, components: [...sbom.components, ...extra] });
    return world;
  }
  const drain = async (page: (after: string | null) => Promise<{ candidates: MatchCandidate[]; next: string | null; total: number }>) => {
    const out: MatchCandidate[][] = [];
    let after: string | null = null;
    do {
      const p = await page(after);
      out.push(p.candidates);
      after = p.next;
    } while (after !== null);
    return out;
  };

  it('pages are bounded, ordered by (advisory, asset) and add up to exactly the full match', async () => {
    const world = await bigWorld();
    const { activities } = detectActivitiesFor(world);
    const full = uniqueByKey(await activities.matchTarget(T, 'tgt-monorepo', 'all'));
    expect(full.length).toBe(9);
    const pages = await drain((after) => activities.matchTargetPage(T, 'tgt-monorepo', 'all', { after, size: 4 }));
    expect(pages.map((p) => p.length)).toEqual([4, 4, 1]);
    expect(JSON.stringify(pages.flat())).toBe(JSON.stringify(full));
    expect(pages.flat().map(matchKey)).toEqual([...pages.flat().map(matchKey)].sort());
    // Same pages from the generic adapter over any matchTarget.
    const generic = await drain((after) => pagedMatchTarget(activities.matchTarget)(T, 'tgt-monorepo', 'all', { after, size: 4 }));
    expect(JSON.stringify(generic)).toBe(JSON.stringify(pages));
    // Restricted to advisory ids, too; size is clamped.
    const one = await activities.matchTargetPage(T, 'tgt-monorepo', ['GHSA-35jh-r3h4-6jhm'], { after: null, size: 0 });
    expect(one).toMatchObject({ total: 9 });
    expect(one.candidates.length).toBe(Math.min(9, DEFAULT_MATCH_PAGE_SIZE));
    expect((await activities.matchTargetPage(T, 'tgt-monorepo', 'all', { after: null, size: 10_000 })).candidates.length).toBe(9);
  });

  it('runs the matcher once per paged match on a worker, recomputes on another, and follows a new SBOM', async () => {
    const world = await bigWorld();
    let calls = 0;
    const base = new DefaultMatcher();
    const matcher = { match: (...a: Parameters<DefaultMatcher['match']>) => { calls++; return base.match(...a); } };
    const { activities } = detectActivitiesFor(world, { matcher });
    const p1 = await activities.matchTargetPage(T, 'tgt-monorepo', 'all', { after: null, size: 4 });
    await activities.matchTargetPage(T, 'tgt-monorepo', 'all', { after: p1.next, size: 4 });
    expect(calls).toBe(1);
    // Another worker process (no cache) resumes from the same cursor with identical results.
    const other = detectActivitiesFor(world, { matcher }).activities;
    const a = await other.matchTargetPage(T, 'tgt-monorepo', 'all', { after: p1.next, size: 4 });
    const b = await activities.matchTargetPage(T, 'tgt-monorepo', 'all', { after: p1.next, size: 4 });
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    // A newer SBOM between pages: the next page comes from it (keyset: nothing before the cursor is repeated).
    const sbom = (await world.inventory.sboms.latest(world.ctx, 'tgt-monorepo'))!;
    await putNewer(world, 'tgt-monorepo', { id: `${sbom.id}-v3`, components: sbom.components.slice(0, 3) });
    const c = await activities.matchTargetPage(T, 'tgt-monorepo', 'all', { after: p1.next, size: 4 });
    expect(c.total).toBeLessThan(9);
    expect(c.candidates.every((x) => matchKey(x) > p1.next!)).toBe(true);
  });

  it('a page stays small even when the whole match would not', async () => {
    const world = await buildFakeWorld({ repos: ['monorepo'] });
    const sbom = (await world.inventory.sboms.latest(world.ctx, 'tgt-monorepo'))!;
    const lodash = sbom.components.find((c) => c.name === 'lodash')!;
    const many = Array.from({ length: 2000 }, (_, i) => ({ ...lodash, id: `c-${String(i).padStart(4, '0')}`, location: { ...lodash.location, manifestPath: `packages/p${i}/node_modules/lodash/package.json` } }));
    await putNewer(world, 'tgt-monorepo', { id: `${sbom.id}-huge`, components: many });
    const { activities } = detectActivitiesFor(world);
    const fullBytes = JSON.stringify(await activities.matchTarget(T, 'tgt-monorepo', 'all')).length;
    const page = await activities.matchTargetPage(T, 'tgt-monorepo', 'all', { after: null, size: DEFAULT_MATCH_PAGE_SIZE });
    expect(page.total).toBe(2000);
    expect(fullBytes).toBeGreaterThan(512 * 1024); // Temporal's blob-size warning
    expect(JSON.stringify(page).length).toBeLessThan(128 * 1024);
  });
});

describe('coverage gaps in the worker (mirror the CLI)', () => {
  it('audits components in ecosystems detect cannot match, once per full match, with counts only', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'] });
    const sbom = (await world.inventory.sboms.latest(world.ctx, 'tgt-node-lodash'))!;
    const base = sbom.components[0]!;
    const comp = (id: string, over: Record<string, unknown>) => ({ ...base, id, purl: undefined, cpe: undefined, ...over });
    await putNewer(world, 'tgt-node-lodash', {
      id: `${sbom.id}-gaps`, coverageGaps: ['gradle build without lockfile: transitive dependencies not resolved'],
      components: [
        ...sbom.components,
        // oci/generic have no name-based scheme (nuget/hex do since Wave 4).
        comp('n1', { ecosystem: 'oci', name: 'nginx' }), comp('n2', { ecosystem: 'oci', name: 'redis' }),
        comp('h1', { ecosystem: 'generic', name: 'libfoo' }),
        comp('u1', { ecosystem: undefined, name: 'actions/checkout' }),
        comp('c1', { ecosystem: 'oci', name: 'with-cpe', cpe: 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*' }), // matchable by CPE
      ] as never,
    });
    const { activities } = detectActivitiesFor(world, { audit: world.platform.audit });
    const p1 = await activities.matchTargetPage(T, 'tgt-node-lodash', 'all', { after: null, size: 1 });
    expect(p1.candidates).toHaveLength(1);
    if (p1.next) await activities.matchTargetPage(T, 'tgt-node-lodash', 'all', { after: p1.next, size: 1 });
    await activities.matchTarget(T, 'tgt-node-lodash', ['GHSA-35jh-r3h4-6jhm']); // advisory-driven round: no coverage event

    const events = (await world.platform.audit.list(T)).filter((e) => e.action === 'detect.coverage_gaps');
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ actor: { type: 'system', ref: 'detect' }, subject: { type: 'target', id: 'tgt-node-lodash' } });
    expect(events[0]!.data).toEqual({
      sbomId: `${sbom.id}-gaps`, sourceRevision: sbom.sourceRevision, components: sbom.components.length + 5,
      unchecked: { generic: 1, oci: 2, unknown: 1 },
      gaps: [
        'gradle build without lockfile: transitive dependencies not resolved',
        '1 generic components were not checked: generic advisories are not supported yet',
        '2 oci components were not checked: oci advisories are not supported yet',
        // Wave 6 D: the CLI's wording; CLI and worker share one assessment (packages/matching/src/coverage.ts).
        '1 components of an unrecognised type were not checked',
      ],
      coverage: {
        checked: 3, total: 7,
        byEcosystem: [
          { key: 'generic', checked: 0, total: 1 }, { key: 'npm', checked: 2, total: 2 },
          { key: 'oci', checked: 1, total: 3 }, { key: 'pkg:unknown', checked: 0, total: 1 },
        ],
      },
      typedGaps: [
        { kind: 'unsupported-ecosystem', ecosystem: 'generic', count: 1, detail: '1 generic components were not checked: generic advisories are not supported yet' },
        { kind: 'unsupported-ecosystem', ecosystem: 'oci', count: 2, detail: '2 oci components were not checked: oci advisories are not supported yet' },
        { kind: 'unsupported-ecosystem', count: 1, detail: '1 components of an unrecognised type were not checked' },
      ],
    });
  });

  it('records nothing when every component can be checked; supportedEcosystems overrides the default', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'] });
    const { activities } = detectActivitiesFor(world, { audit: world.platform.audit });
    await activities.matchTarget(T, 'tgt-node-lodash', 'all');
    expect((await world.platform.audit.list(T)).filter((e) => e.action === 'detect.coverage_gaps')).toEqual([]);

    const strict = detectActivitiesFor(world, { audit: world.platform.audit, supportedEcosystems: ['pypi'] }).activities;
    await strict.matchTarget(T, 'tgt-node-lodash', 'all');
    const [ev] = (await world.platform.audit.list(T)).filter((e) => e.action === 'detect.coverage_gaps');
    expect(ev?.data['unchecked']).toMatchObject({ npm: expect.any(Number) });
    expect(coverageGapMessages({ npm: 2, unknown: 1 })).toEqual([
      '2 npm components were not checked: npm advisories are not supported yet',
      '1 components of an unrecognised type (e.g. GitHub Actions, git dependencies) were not checked',
    ]);
  });
});
