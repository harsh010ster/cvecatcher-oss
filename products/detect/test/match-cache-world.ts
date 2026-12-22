/**
 * Synthetic multi-tenant world for the match-cache measurement and equivalence tests.
 *
 * A universe of `packageVersions` package@versions (half as many packages, two versions each; npm, PyPI, Maven, Go and
 * a few CPE-only components) and an advisory corpus naming ~20% of the packages (1-3 advisories each, overlapping
 * ranges, some withdrawn, plus distractor advisories for packages nobody uses). Each of `tenants` tenants has one
 * target whose SBOM holds a random `share` (default 80%) of the universe. Deterministic (seeded).
 *
 * Advisories live in the real PgAdvisoryStore on PGlite (the candidate query is the DB cost the cache saves); tenant
 * SBOMs and targets live in the contract fakes (not what is measured).
 */
import {
  assetId, canonicalJson, FactoryRegistry, type Advisory, type AffectedRange, type AiProvider, type AiProviderKey, type Asset,
  type Ecosystem, type MatchCandidate, type Priority, type Sbom, type TenantContext, type TenantId,
} from '@cvecatcher/contracts';
import {
  FakeDependencyTrackClient, FakeGitHubClient, FakeRedactor, InMemoryAiCallLog, InMemoryFindingRepository, InMemorySbomRepository,
  InMemoryTargetRepository, InMemoryTenantRepository, InMemoryVerdictCache, RecordingLogger, RecordingMeter, fixedClock,
} from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
// Test-only: the real advisory store (detect does not depend on advisory-plane; apps/worker wires it).
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore } from '../../../packages/advisory-plane/src/index.js';
import { createDetectActivities, detectMigrationsDir, type MatchCacheStore } from '../src/index.js';
import { rng } from './incremental-world.js';

export interface WorldOptions {
  tenants: number;
  packageVersions: number;
  /** Fraction of the universe each tenant uses. */
  share?: number;
  seed?: number;
}

export interface World {
  db: Db;
  advisories: PgAdvisoryStore;
  tenants: TenantId[];
  targets: InMemoryTargetRepository;
  sboms: InMemorySbomRepository;
  ctxs: Map<TenantId, TenantContext>;
  /** Distinct package@versions over all tenants, and total assets. */
  distinct: number;
  assets: number;
  advisoryCount: number;
}

const NOW = '2026-11-01T00:00:00.000Z';
const ECOS: readonly Ecosystem[] = ['npm', 'pypi', 'maven', 'go'];
const VERSIONS = ['1.0.0', '1.2.0', '1.4.1', '2.0.0', '2.3.5', '3.1.0'];
export const targetIdOf = (t: TenantId) => `tgt-${t}`;

interface Pkg { eco: Ecosystem | 'cpe'; name: string; vendor?: string }

function pkgOf(i: number): Pkg {
  const n = String(i).padStart(5, '0');
  if (i % 50 === 49) return { eco: 'cpe', name: `prod-${n}`, vendor: 'acme' };
  const eco = ECOS[i % ECOS.length]!;
  if (eco === 'maven') return { eco, name: `org.example:lib-${n}` };
  if (eco === 'go') return { eco, name: `github.com/example/mod-${n}` };
  if (eco === 'pypi') return { eco, name: `pylib-${n}` };
  return { eco, name: `pkg-${n}` };
}

function assetFor(tenantId: TenantId, targetId: string, p: Pkg, version: string): Asset {
  const location = { targetId, manifestPath: 'sbom.json', direct: true };
  if (p.eco === 'cpe') {
    const cpe = `cpe:2.3:a:${p.vendor}:${p.name}:${version}:*:*:*:*:*:*:*`;
    return { id: assetId(tenantId, targetId, 'sbom.json', cpe), tenantId, kind: 'package', name: p.name, version, cpe, location };
  }
  const v = p.eco === 'go' ? `v${version}` : version;
  const purl = p.eco === 'maven' ? `pkg:maven/${p.name.replace(':', '/')}@${v}`
    : p.eco === 'go' ? `pkg:golang/${p.name}@${v}`
    : `pkg:${p.eco}/${p.name}@${v}`;
  return { id: assetId(tenantId, targetId, 'sbom.json', purl), tenantId, kind: 'package', ecosystem: p.eco, name: p.name, version: v, purl, location };
}

function affectedFor(p: Pkg, introduced: string, fixed: string): AffectedRange {
  const ranges: AffectedRange['ranges'] = [{ type: p.eco === 'maven' || p.eco === 'pypi' ? 'ECOSYSTEM' : 'SEMVER', events: [{ introduced }, { fixed }] }];
  if (p.eco === 'cpe') return { cpe: `cpe:2.3:a:${p.vendor}:${p.name}:*:*:*:*:*:*:*:*`, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced }, { fixed }] }] };
  return { ecosystem: p.eco, packageName: p.name, ranges };
}

function advisoriesFor(packages: number, r: ReturnType<typeof rng>): Advisory[] {
  const out: Advisory[] = [];
  let n = 0;
  const add = (affected: AffectedRange[], withdrawn = false) => {
    const id = `CVE-2099-${String(n++).padStart(6, '0')}`;
    out.push({
      id, aliases: [`GHSA-wp83-${String(n).padStart(6, '0')}`], sources: ['osv'], summary: 'wp83 synthetic', published: '2026-10-01T00:00:00Z',
      modified: `2026-10-${String(1 + (n % 28)).padStart(2, '0')}T00:00:00Z`, cvss: [{ version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', score: 9.8 }],
      affected, references: [], ...(withdrawn ? { withdrawn: '2026-10-15T00:00:00Z' } : {}),
    });
  };
  for (let i = 0; i < packages; i++) {
    if (r.next() >= 0.2) continue;
    const p = pkgOf(i);
    const k = 1 + r.int(3);
    for (let j = 0; j < k; j++) {
      const lo = VERSIONS[r.int(3)]!;
      const hi = VERSIONS[3 + r.int(3)]!;
      const aff = [affectedFor(p, lo, hi)];
      // Some advisories carry two overlapping ranges for the same package (one per source record).
      if (r.next() < 0.2) aff.push(affectedFor(p, '0', VERSIONS[1 + r.int(4)]!));
      add(aff, r.next() < 0.03);
    }
  }
  // Distractors: packages outside the universe (the store is bigger than what tenants use).
  for (let i = 0; i < Math.floor(packages / 2); i++) add([affectedFor(pkgOf(packages + i), '0', '9.9.9')]);
  return out;
}

export async function buildWorld(o: WorldOptions): Promise<World> {
  const r = rng(o.seed ?? 83);
  const db = await createPgliteDb();
  await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR, detectMigrationsDir]);
  const advisories = new PgAdvisoryStore(db);
  const packages = Math.ceil(o.packageVersions / 2);
  const corpus = advisoriesFor(packages, r);
  await advisories.upsert(corpus);

  const universe: { p: Pkg; version: string }[] = [];
  for (let i = 0; i < packages && universe.length < o.packageVersions; i++) {
    const p = pkgOf(i);
    const a = r.int(VERSIONS.length);
    const b = (a + 1 + r.int(VERSIONS.length - 1)) % VERSIONS.length;
    universe.push({ p, version: VERSIONS[a]! });
    if (universe.length < o.packageVersions) universe.push({ p, version: VERSIONS[b]! });
  }

  const targets = new InMemoryTargetRepository();
  const sboms = new InMemorySbomRepository();
  const ctxs = new Map<TenantId, TenantContext>();
  const tenants: TenantId[] = [];
  const used = new Set<number>();
  let assets = 0;
  for (let t = 0; t < o.tenants; t++) {
    const tenantId = `t-${String(t).padStart(3, '0')}`;
    tenants.push(tenantId);
    const ctx: TenantContext = { tenantId, region: 'eu', logger: new RecordingLogger() };
    ctxs.set(tenantId, ctx);
    const targetId = targetIdOf(tenantId);
    await targets.upsert(ctx, { id: targetId, tenantId, kind: 'repo', ref: `${tenantId}/app`, internetFacing: t % 2 === 0, environment: 'prod' });
    const components: Asset[] = [];
    universe.forEach((u, i) => {
      if (r.next() >= (o.share ?? 0.8)) return;
      used.add(i);
      components.push(assetFor(tenantId, targetId, u.p, u.version));
    });
    assets += components.length;
    const sbom: Sbom = {
      id: `sbom-${tenantId}`, tenantId, targetId, format: 'cyclonedx-1.6', generatedAt: '2026-11-01T00:00:00.000Z',
      generator: { name: 'wp83', version: '0' }, sourceRevision: 'r1', components,
    };
    await sboms.put(ctx, sbom);
  }
  return { db, advisories, tenants, targets, sboms, ctxs, distinct: used.size, assets, advisoryCount: corpus.length };
}

/** createDetectActivities over the world, optionally with a match cache; the meter counts candidate queries and matcher calls. */
export function detectFor(w: World, opts: { cache?: MatchCacheStore; meter?: RecordingMeter } = {}) {
  return createDetectActivities({
    contextFor: async (t) => w.ctxs.get(t)!, clock: fixedClock(NOW), tenants: new InMemoryTenantRepository(), advisories: w.advisories,
    targets: w.targets, sboms: w.sboms, findings: new InMemoryFindingRepository(),
    ownership: { resolve: async () => ({ teamId: 'security-triage', resolvedBy: 'default' as const, matchedRule: 'wp83' }) },
    reachability: [], aiProviders: new FactoryRegistry<AiProviderKey, AiProvider>('AiProvider'), redactor: new FakeRedactor(),
    verdictCache: new InMemoryVerdictCache(), aiCallLog: new InMemoryAiCallLog(), github: new FakeGitHubClient(),
    dependencyTrack: new FakeDependencyTrackClient(),
    ...(opts.cache ? { matchCache: { store: opts.cache } } : {}),
    ...(opts.meter ? { meter: opts.meter } : {}),
  });
}

export interface SweepResult {
  /** canonicalJson of {candidates, priorities} per tenant. */
  outputs: Map<TenantId, string>;
  candidates: number;
  matchMs: number;
  scoreMs: number;
  candidateQueries: number;
  matcherCalls: number;
  matcherMs: number;
  candidateQueryMs: number;
}

/**
 * One detect sweep: every tenant's target fully matched through the paged path detectWorkflow uses
 * (matchTargetPage, 'all'), then every candidate scored with tenant context (scoreCandidate). Times are wall time.
 */
export async function sweep(w: World, opts: { cache?: MatchCacheStore; pageSize?: number } = {}): Promise<SweepResult> {
  const meter = new RecordingMeter();
  const detect = detectFor(w, { ...opts, meter });
  const outputs = new Map<TenantId, string>();
  let matchMs = 0, scoreMs = 0, total = 0;
  for (const tenantId of w.tenants) {
    const t0 = performance.now();
    const candidates: MatchCandidate[] = [];
    for (let after: string | null = null; ;) {
      const page = await detect.matchTargetPage(tenantId, targetIdOf(tenantId), 'all', { after, size: opts.pageSize ?? 500 });
      candidates.push(...page.candidates);
      if (page.next === null) break;
      after = page.next;
    }
    const t1 = performance.now();
    const priorities: Priority[] = [];
    for (const c of candidates) priorities.push(await detect.scoreCandidate(tenantId, c));
    const t2 = performance.now();
    matchMs += t1 - t0;
    scoreMs += t2 - t1;
    total += candidates.length;
    outputs.set(tenantId, canonicalJson({ candidates, priorities }));
  }
  const events = (label: string) => meter.records.filter((x) => x.label === label).length;
  return {
    outputs, candidates: total, matchMs, scoreMs,
    candidateQueries: events('detect.candidate_query'), matcherCalls: events('detect.matcher'),
    candidateQueryMs: meter.total({ label: 'detect.candidate_query' }), matcherMs: meter.total({ label: 'detect.matcher' }),
  };
}
