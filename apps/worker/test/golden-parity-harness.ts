/**
 * One golden case through the worker's Detect path, composed exactly as production composes it
 * (composeWorker: registries.ts inventory sources with CdxgenRepoSource reader-first, PgAdvisoryStore, the real
 * DefaultMatcher / DefaultScorer, detect activities), on PGlite. No Temporal server: the activities are called in the
 * order detectWorkflow calls them (generateAndStoreSbom -> matchTargetPage until done -> resolveOwner ->
 * scoreCandidate per candidate, one finding per findingId).
 *
 * The advisory database is loaded like `cvecatcher-admin backfill` (apps/worker/src/admin.ts): the case's OSV dumps
 * in full (no package filter; the worker keeps a shared corpus), then KEV and EPSS through the worker's own feeds.
 * The case is materialised by the CLI's golden replay (apps/cli/test/determinism-golden.ts), so both sides read the
 * same checkout, the same recorded cdxgen output, the same OSV dumps and the same fixed clock.
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { delimiter, join } from 'node:path';
import { importOsvBulk, PgAdvisoryStore, backfillEnrichments } from '@cvecatcher/advisory-plane';
import { encodeAdvisoryCursor, findingId, type Advisory, type AuditEvent, type CoverageGap, type CoverageSummary, type MatchCandidate, type OwnerMatch, type Priority, type Sbom, type Target } from '@cvecatcher/contracts';
import type { DetectActivities, InventoryActivities } from '@cvecatcher/contracts/temporal';
import { fixedClock } from '@cvecatcher/contracts/fakes';
import type { DetectPagingActivities } from '@cvecatcher/detect';
import { PgTargetRepository } from '@cvecatcher/inventory';
import { createPgliteDb, JsonLogger, migrate, PgTenantRepository, type Db } from '@cvecatcher/platform-core';
import { GOLDEN_NOW, goldenHttp, goldenTools, type PreparedCase } from '../../cli/test/determinism-golden.js';
import { bootstrapTenant, composeWorker, migrationDirs } from '../src/compose.js';
import type { WorkerExtraEnv } from '../src/extra-env.js';
import { config, TENANT } from './helpers.js';

export const GOLDEN_TARGET_ID = 'golden-target';

export interface WorkerFinding {
  findingId: string;
  candidate: MatchCandidate;
  owner: OwnerMatch;
  priority: Priority;
}

export interface WorkerRun {
  target: Target;
  /** The SBOM detect reads (inventory activity -> PgSbomRepository -> latestSbom). */
  sbom: Sbom;
  /** The same inventory source's SBOM before it was stored (CdxgenRepoSource.generateSbom called directly). */
  sourceSbom: Sbom;
  /** Every advisory in the worker's advisory store, in (modified, id) order. */
  advisories: Advisory[];
  /** Unique (advisory, asset) candidates in page order, as detectWorkflow receives them. */
  candidates: MatchCandidate[];
  /** One per findingId (what the lifecycle workflows are started for). */
  findings: WorkerFinding[];
  /** The `detect.coverage_gaps` audit record of the full match, or null when detect found no gap to record. */
  coverageAudit: { gaps: string[]; coverage: CoverageSummary; typedGaps: CoverageGap[]; unchecked: Record<string, number>; components: number } | null;
  /** matchTarget (the unpaged contract activity) over the same SBOM. */
  unpaged: MatchCandidate[];
}

/** A silent logger: the harness never prints (tests assert on results). */
const silent = () => new JsonLogger({ app: 'wp66-golden-parity' }, undefined, () => {});

/** createDetectActivities returns matchTargetPage alongside the contract activities (BuiltActivities types only those). */
function hasPaging(d: DetectActivities): d is DetectActivities & DetectPagingActivities {
  return typeof (d as Partial<DetectPagingActivities>).matchTargetPage === 'function';
}

/**
 * The worker runs cdxgen sandboxed (Node permission model), which needs cdxgen's package directory: it is looked up on
 * PATH (resolveCdxgenRoot). The golden replay never runs cdxgen (goldenTools answers with the recorded output), so an
 * empty stub package is put first on PATH for the duration of the run. Only the sandbox env differs from the CLI's
 * unsandboxed replay, and the replay ignores env.
 */
async function withCdxgenStub<T>(root: string, fn: () => Promise<T>): Promise<T> {
  const pkg = join(root, 'cdxgen-stub');
  await mkdir(join(pkg, 'bin'), { recursive: true });
  await writeFile(join(pkg, 'package.json'), '{"name":"cdxgen-stub","private":true}\n');
  await writeFile(join(pkg, 'bin', 'cdxgen'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
  const before = process.env['PATH'];
  process.env['PATH'] = `${join(pkg, 'bin')}${delimiter}${before ?? ''}`;
  try {
    return await fn();
  } finally {
    process.env['PATH'] = before;
  }
}

export async function runWorkerCase(c: PreparedCase, o: { pageSize?: number; db?: Db } = {}): Promise<WorkerRun> {
  const db = o.db ?? (await createPgliteDb());
  try {
    await migrate(db, migrationDirs());
    const clock = fixedClock(GOLDEN_NOW);
    const logger = silent();
    const http = goldenHttp(c.recordings);
    const runner = goldenTools(c);
    const ref = `golden/${c.name}`;
    // registries.ts reads these from VC_* env; the golden case's options map onto them one to one.
    const extra: WorkerExtraEnv = {
      devLocalRepos: { [ref]: c.checkout },
      ...(c.opts.exclude?.length ? { inventoryExclude: c.opts.exclude } : {}),
      ...(c.opts.resolveTransitive ? { transitiveResolver: 'deps.dev' as const } : {}),
    };
    const cfg = config();
    const comp = composeWorker({ config: cfg, extra, db, logger, http, runner, clock });
    await bootstrapTenant(new PgTenantRepository(db), cfg, clock);

    // Advisory plane, as `cvecatcher-admin backfill` loads it.
    const store = new PgAdvisoryStore(db);
    await importOsvBulk({ ecosystems: c.osvEcosystems, store, runner, http, logger, mirrorDir: join(c.root, 'osv-mirror'), cacheDownloads: true, batchSize: 2000 });
    await store.setCursor('kev', null);
    await store.setCursor('epss', null);
    await backfillEnrichments(comp.registries.feeds.get('kev'), store, logger);
    await backfillEnrichments(comp.registries.feeds.get('epss'), store, logger);

    // The target the CLI scans: same ref, not internet-facing, prod.
    const ctx = await comp.deps.context(TENANT);
    const target: Target = { id: GOLDEN_TARGET_ID, tenantId: TENANT, kind: 'repo', ref, defaultBranch: 'main', internetFacing: false, environment: 'prod' };
    await new PgTargetRepository(db).upsert(ctx, target);

    const inventory = comp.activities.inventory as InventoryActivities;
    await withCdxgenStub(c.root, () => inventory.generateAndStoreSbom(TENANT, target.id));
    const sbom = await inventory.latestSbom(TENANT, target.id);
    if (!sbom) throw new Error(`${c.name}: the worker stored no SBOM`);
    const sourceSbom = await withCdxgenStub(c.root, () => comp.registries.inventorySources.get('cdxgen-repo').generateSbom(ctx, target));

    const detect = comp.activities.detect;
    if (!hasPaging(detect)) throw new Error('the worker\'s detect activities have no matchTargetPage');
    const candidates: MatchCandidate[] = [];
    let after: string | null = null;
    for (;;) {
      const page = await detect.matchTargetPage(TENANT, target.id, 'all', { after, size: o.pageSize ?? 500 });
      candidates.push(...page.candidates);
      if (page.next === null) break;
      after = page.next;
    }
    const unpaged = await detect.matchTarget(TENANT, target.id, 'all');

    const findings = new Map<string, WorkerFinding>();
    for (const candidate of candidates) {
      const owner = await detect.resolveOwner(TENANT, candidate.asset, candidate.asset.location.targetId);
      const priority = await detect.scoreCandidate(TENANT, candidate);
      const id = findingId(TENANT, candidate.advisoryId, candidate.asset.id, owner.teamId);
      if (!findings.has(id)) findings.set(id, { findingId: id, candidate, owner, priority });
    }

    const audit = (await comp.deps.audit.list(TENANT, { limit: 10_000 })).filter((e: AuditEvent) => e.action === 'detect.coverage_gaps');
    const last = audit.at(-1);
    const coverageAudit = last ? (last.data as unknown as NonNullable<WorkerRun['coverageAudit']>) : null;
    const advisories: Advisory[] = [];
    for (let since = ''; ;) {
      const page = await store.listModifiedSince(since, 1000);
      advisories.push(...page);
      if (page.length < 1000) break;
      since = encodeAdvisoryCursor(page.at(-1)!.modified, page.at(-1)!.id);
    }
    return { target, sbom, sourceSbom, advisories, candidates, findings: [...findings.values()], coverageAudit, unpaged };
  } finally {
    if (!o.db) await db.close();
  }
}
