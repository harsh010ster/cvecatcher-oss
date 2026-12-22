import { describe, expect, it } from 'vitest';
import { activeProducts } from '../src/entitlements.js';
import { planWorkers, type BuiltActivities } from '../src/workers.js';
import { fakeModules } from './helpers.js';

const NOW = new Date('2026-11-28T12:00:00Z');
const fn = (n: string) => async () => n;

function built(modules = fakeModules(), products: string[] = ['detect']): BuiltActivities {
  return {
    advisory: { fetchAdvisoryPage: fn('fetchAdvisoryPage'), getAdvisory: fn('getAdvisory'), listAdvisoriesModifiedSince: fn('list'), advisoryHeadCursor: fn('head') } as never,
    platform: { hasEntitlement: fn('h'), getFinding: fn('g'), upsertFinding: fn('u'), transitionFinding: fn('t'), audit: fn('a') } as never,
    inventory: { listTargets: fn('l'), generateAndStoreSbom: fn('g'), uploadSbomToDependencyTrack: fn('u'), latestSbom: fn('s'), assetPresent: fn('p') } as never,
    notify: { notifyOwner: fn('n') } as never,
    detect: modules.detect.createActivities({} as never),
    ...(products.includes('watch') ? { watch: modules.watch.createActivities({} as never) } : {}),
    ...(products.includes('fix') ? { fix: modules.fix.createActivities({} as never) } : {}),
  };
}

describe('activeProducts', () => {
  it('detect is always on, even with no entitlements', () => {
    expect(activeProducts([], NOW)).toEqual(['detect']);
  });
  it('orders products deterministically and ignores comply/vendor (no workers)', () => {
    expect(activeProducts([{ product: 'fix' }, { product: 'comply' }, { product: 'watch' }, { product: 'vendor' }], NOW)).toEqual(['detect', 'watch', 'fix']);
  });
  it('drops expired trials (expiry at exactly now counts as expired)', () => {
    expect(activeProducts([{ product: 'watch', trial: true, expiresAt: '2026-11-28T12:00:00Z' }], NOW)).toEqual(['detect']);
    expect(activeProducts([{ product: 'watch', trial: true, expiresAt: '2026-12-28T00:00:00Z' }], NOW)).toEqual(['detect', 'watch']);
  });
});

describe('planWorkers (entitlement gating)', () => {
  it('a detect-only tenant registers no watch/fix workers and no watch/fix activities', () => {
    const modules = fakeModules();
    const specs = planWorkers({ products: ['detect'], modules, activities: built(modules), maxConcurrentActivities: 20 });
    expect(specs.map((s) => s.taskQueue)).toEqual(['vc-advisory', 'vc-detect', 'vc-ai']);
    const all = specs.flatMap((s) => Object.keys(s.activities));
    for (const a of ['checkFixAvailability', 'classifyReleaseRisk', 'proposeRemediation', 'attemptAiPatch', 'evaluateAutoMerge', 'mergeRemediation']) {
      expect(all).not.toContain(a);
    }
    expect(specs.map((s) => s.workflowsPath)).not.toContain('/fake/watch/workflows.ts');
    expect(specs.map((s) => s.workflowsPath)).not.toContain('/fake/fix/workflows.ts');
  });

  it('wires each queue with its workflows and activities', () => {
    const modules = fakeModules();
    const specs = planWorkers({ products: ['detect', 'watch', 'fix'], modules, activities: built(modules, ['watch', 'fix']), maxConcurrentActivities: 20 });
    const byQueue = Object.fromEntries(specs.map((s) => [s.taskQueue, s]));
    expect(Object.keys(byQueue)).toEqual(['vc-advisory', 'vc-detect', 'vc-watch', 'vc-fix', 'vc-ai']);
    expect(Object.keys(byQueue['vc-advisory']!.activities).sort()).toEqual(['advisoryHeadCursor', 'fetchAdvisoryPage', 'getAdvisory', 'listAdvisoriesModifiedSince']);
    expect(byQueue['vc-advisory']!.workflowsPath).toBe('/fake/detect/workflows.ts');
    expect(Object.keys(byQueue['vc-detect']!.activities)).toEqual(expect.arrayContaining(['hasEntitlement', 'matchTarget', 'analyzeReachability', 'generateAndStoreSbom', 'notifyOwner', 'getAdvisory']));
    expect(byQueue['vc-detect']!.activities).not.toHaveProperty('fetchAdvisoryPage');
    expect(byQueue['vc-watch']!.workflowsPath).toBe('/fake/watch/workflows.ts');
    expect(Object.keys(byQueue['vc-watch']!.activities)).toEqual(expect.arrayContaining(['checkFixAvailability', 'classifyReleaseRisk', 'transitionFinding', 'notifyOwner']));
    expect(byQueue['vc-fix']!.workflowsPath).toBe('/fake/fix/workflows.ts');
    expect(Object.keys(byQueue['vc-fix']!.activities)).toEqual(expect.arrayContaining(['proposeRemediation', 'mergeRemediation', 'transitionFinding']));
    // vc-ai: activity-only, AI-capable activities of the entitled products, smaller concurrency.
    expect(byQueue['vc-ai']!.workflowsPath).toBeUndefined();
    expect(Object.keys(byQueue['vc-ai']!.activities).sort()).toEqual(['analyzeReachability', 'attemptAiPatch', 'classifyReleaseRisk']);
    expect(byQueue['vc-ai']!.maxConcurrentActivityTaskExecutions).toBe(5);
    expect(byQueue['vc-detect']!.maxConcurrentActivityTaskExecutions).toBe(20);
  });

  it('watch without fix: no vc-fix queue', () => {
    const modules = fakeModules();
    const specs = planWorkers({ products: ['detect', 'watch'], modules, activities: built(modules, ['watch']), maxConcurrentActivities: 1 });
    expect(specs.map((s) => s.taskQueue)).toEqual(['vc-advisory', 'vc-detect', 'vc-watch', 'vc-ai']);
    expect(specs.at(-1)!.maxConcurrentActivityTaskExecutions).toBe(1);
  });

  it('refuses inconsistent input', () => {
    const modules = fakeModules();
    expect(() => planWorkers({ products: ['watch'] as never, modules, activities: built(modules), maxConcurrentActivities: 1 })).toThrow(/detect is always on/);
    expect(() => planWorkers({ products: ['detect', 'watch'], modules, activities: built(modules), maxConcurrentActivities: 1 })).toThrow(/watch activities missing/);
  });
});

describe('detect queue registers every advisory activity its workflows call (dogfood D5)', () => {
  it('matches advisory.<name>( calls in products/detect/src/workflows', async () => {
    const { readdirSync, readFileSync } = await import('node:fs');
    const { fileURLToPath } = await import('node:url');
    const { DETECT_ADVISORY_ACTIVITIES } = await import('../src/workers.js');
    const dir = fileURLToPath(new URL('../../../products/detect/src/workflows/', import.meta.url));
    const called = new Set<string>();
    // advisory-sync runs on the vc-advisory queue (all advisory activities); everything else runs on vc-detect.
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.ts') && x !== 'advisory-sync.ts')) {
      for (const m of readFileSync(dir + f, 'utf8').matchAll(/\badvisory\.(\w+)\(/g)) called.add(m[1]!);
    }
    expect(called.size).toBeGreaterThan(0);
    for (const name of called) expect(DETECT_ADVISORY_ACTIVITIES as readonly string[], name).toContain(name);
  });
});
