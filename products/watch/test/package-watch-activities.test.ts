/**
 * WP-77 activities: watchedPackages, checkPackageFixes (one registry lookup per package, fanned out to its AFFECTED
 * findings, bounded memory and result size) and the fix-watch hand-over. No Temporal server needed.
 */
import { describe, expect, it } from 'vitest';
import { workflowIds, type Finding } from '@cvecatcher/contracts';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import {
  createPackageWatchHandoverActivities,
  memoizeListVersions,
  type FixWatchDirectory,
} from '../src/index.js';
import { CountingRegistry, PagedFindingRepository, packageWatchWorld, pkgName, statesOf, T } from './package-watch-world.js';

const AT = '2026-02-01T00:00:00.000Z';
const npm = (packageName: string) => ({ ecosystem: 'npm' as const, packageName });

describe('watchedPackages', () => {
  it('1,000 AFFECTED findings over 50 packages are 50 packages, sorted', async () => {
    const w = await packageWatchWorld();
    const pkgs = await w.watch.watchedPackages!(T);
    expect(pkgs).toHaveLength(50);
    expect(pkgs[0]).toEqual(npm('pkg-00'));
    expect(pkgs.at(-1)).toEqual(npm('pkg-49'));
  });

  it('falls back to paging AFFECTED findings when the store has no watchedPackages', async () => {
    const w = await packageWatchWorld({ findings: 30, packages: 3 });
    const findings = Object.assign(Object.create(w.findings) as typeof w.findings, { watchedPackages: undefined });
    const { createWatchActivities } = await import('../src/index.js');
    const watch = createWatchActivities({ ...w.deps, findings });
    expect(await watch.watchedPackages!(T)).toEqual([npm('pkg-00'), npm('pkg-01'), npm('pkg-02')]);
  });
});

describe('checkPackageFixes', () => {
  it('one sweep over 50 packages makes 50 registry lookups, not 1,000', async () => {
    const w = await packageWatchWorld();
    for (const pkg of await w.watch.watchedPackages!(T)) expect(await w.watch.checkPackageFixes!(T, pkg, AT)).toEqual([]);
    expect(w.registry.count()).toBe(50);
    expect([...w.registry.lookups.values()].every((n) => n === 1)).toBe(true);
    // Fix status (no-fix lane vs. released upstream) is recorded on the finding, as checkFixAvailability does.
    expect((await w.findings.get(w.ctx, w.byPackage.get('pkg-00')![0]!))?.fixStatus).toBe('released'); // the advisory names a fixed version; the registry lacks it yet
  });

  it('a release fans out to exactly the findings on that package, sorted by finding id, with one lookup', async () => {
    const w = await packageWatchWorld();
    w.registry.publish('pkg-07');
    const found = await w.watch.checkPackageFixes!(T, npm('pkg-07'), AT);
    expect(found.map((r) => r.findingId)).toEqual(w.byPackage.get('pkg-07'));
    expect(found).toHaveLength(20);
    expect(found[0]!.fix).toMatchObject({ currentVersion: '1.0.0', targetVersion: '1.1.0', bump: 'minor', foundAt: AT });
    expect(w.registry.count('pkg-07')).toBe(1);
    expect(w.registry.count()).toBe(1);
    // The activity never transitions: that is the daemon's job (risk, audit, notify).
    expect(await statesOf(w, w.byPackage.get('pkg-07')!)).toEqual(Array(20).fill('AFFECTED'));
  });

  it('gives each finding the same fix checkFixAvailability computes for it alone', async () => {
    const w = await packageWatchWorld({ findings: 10, packages: 2 });
    w.registry.publish('pkg-01');
    const found = await w.watch.checkPackageFixes!(T, npm('pkg-01'), AT);
    for (const r of found) expect(await w.watch.checkFixAvailability(T, r.findingId, AT)).toEqual(r.fix);
  });

  it('pages through findings (bounded memory) and only looks at AFFECTED ones', async () => {
    const w = await packageWatchWorld({ deps: { packageWatch: { pageSize: 7 } } });
    const ids = w.byPackage.get('pkg-03')!;
    await w.findings.transition(w.ctx, ids[0]!, 'NOT_AFFECTED', { updatedAt: AT });
    w.registry.publish('pkg-03');
    const repo = w.findings as PagedFindingRepository;
    repo.pages.length = 0;
    const found = await w.watch.checkPackageFixes!(T, npm('pkg-03'), AT);
    expect(found.map((r) => r.findingId)).toEqual(ids.slice(1));
    expect(repo.pages).toEqual([7, 7, 5]);
    expect(Math.max(...repo.pages)).toBeLessThanOrEqual(7);
  });

  it('works on a store without paging (contracts fake) too', async () => {
    const w = await packageWatchWorld({ findings: 40, packages: 2, paged: false });
    w.registry.publish('pkg-00');
    expect(await w.watch.checkPackageFixes!(T, npm('pkg-00'), AT)).toHaveLength(20);
  });

  it('bounds the result (activity payload); the rest stays AFFECTED for the next round', async () => {
    const w = await packageWatchWorld({ deps: { packageWatch: { maxFixesPerCall: 8 } } });
    w.registry.publish('pkg-11');
    const found = await w.watch.checkPackageFixes!(T, npm('pkg-11'), AT);
    expect(found).toHaveLength(8);
    expect(w.registry.count('pkg-11')).toBe(1);
  });

  it('a package nobody waits on costs no registry lookup', async () => {
    const w = await packageWatchWorld({ findings: 10, packages: 2 });
    expect(await w.watch.checkPackageFixes!(T, npm('left-pad'), AT)).toEqual([]);
    expect(w.registry.count()).toBe(0);
  });

  it('is tenant-scoped', async () => {
    const w = await packageWatchWorld({ findings: 10, packages: 2 });
    w.registry.publish('pkg-00');
    expect(await w.watch.checkPackageFixes!('t-other', npm('pkg-00'), AT)).toEqual([]);
  });
});

describe('memoizeListVersions', () => {
  it('memoizes per name, routes `this.listVersions` through the memo and hands out copies', async () => {
    const reg = new CountingRegistry([pkgName(0), pkgName(1)]);
    const view = memoizeListVersions(reg);
    const a = await view.listVersions('pkg-00');
    a.push({ version: '9.9.9' });
    expect(await view.listVersions('pkg-00')).toEqual([{ version: '1.0.0' }]);
    await view.minimalSafeUpgrade({ packageName: 'pkg-00', currentVersion: '1.0.0', advisory: { id: 'x', aliases: [], sources: [], summary: '', published: '', modified: '', cvss: [], references: [], affected: [] }, otherAdvisories: [], now: '' });
    expect(reg.count('pkg-00')).toBe(1);
    await view.listVersions('pkg-01');
    expect(reg.count()).toBe(2);
    expect(view.key).toBe('npm');
  });
});

// ------------------------------------------------------------------ hand-over
class FakeDirectory implements FixWatchDirectory {
  readonly running = new Set<string>();
  readonly log: string[] = [];
  readonly signals: { workflowId: string; name: string; arg: unknown }[] = [];
  async *runningFixWatches() {
    for (const id of [...this.running].sort()) if (id.startsWith('fixwatch:')) yield id;
  }
  async isRunning(_t: string, id: string) { return this.running.has(id); }
  async cancel(_t: string, id: string) {
    this.log.push(`cancel ${id}`);
    return this.running.delete(id) ? ('cancelled' as const) : ('not_found' as const);
  }
  async signal(_t: string, workflowId: string, name: string, arg: unknown) {
    this.log.push(`signal ${name} ${workflowId}`);
    if (!this.running.has(workflowId) && !workflowId.startsWith('lifecycle:')) return 'not_found' as const;
    this.signals.push({ workflowId, name, arg });
    return 'delivered' as const;
  }
}

describe('handOverFixWatches', () => {
  async function setup() {
    const w = await packageWatchWorld({ findings: 6, packages: 3 });
    const dir = new FakeDirectory();
    const ids = [...w.byPackage.values()].flat().sort();
    for (const id of ids) dir.running.add(workflowIds.fixWatch(id));
    // One finding already has its fix (its fix-watch is finishing): left alone.
    const done = ids[0]!;
    await w.findings.transition(w.ctx, done, 'FIX_AVAILABLE', { updatedAt: AT });
    // A fix-watch for a finding that no longer exists: left alone too.
    dir.running.add(workflowIds.fixWatch('gone'));
    const handover = createPackageWatchHandoverActivities({ findings: w.findings, context: async (t) => tenantContext(t), temporal: dir, batchSize: 2 });
    return { w, dir, ids, done, handover };
  }

  it('does nothing while the daemon is not running', async () => {
    const { dir, handover } = await setup();
    const before = dir.running.size;
    expect(await handover.handOverFixWatches(T, AT)).toEqual({ daemonRunning: false, cancelled: 0, kept: 0, gone: 0, packagesSignalled: 0 });
    expect(dir.running.size).toBe(before);
  });

  it('signals the daemon with the packages first, then cancels their fix-watches and wakes the lifecycles; idempotent', async () => {
    const { w, dir, ids, done, handover } = await setup();
    dir.running.add(workflowIds.packageWatch(T));
    const r = await handover.handOverFixWatches(T, AT);
    expect(r).toEqual({ daemonRunning: true, cancelled: 5, kept: 2, gone: 0, packagesSignalled: 3 });
    expect([...dir.running].sort()).toEqual([workflowIds.fixWatch(done), workflowIds.fixWatch('gone'), workflowIds.packageWatch(T)].sort());

    // Every cancel comes after the daemon was told about that finding's package.
    const daemonSignals = dir.signals.filter((s) => s.workflowId === workflowIds.packageWatch(T));
    const told = new Set(daemonSignals.flatMap((s) => (s.arg as { packages: { packageName: string }[] }).packages.map((p) => p.packageName)));
    expect([...told].sort()).toEqual(['pkg-00', 'pkg-01', 'pkg-02']);
    for (const id of ids.filter((x) => x !== done)) {
      const f = (await w.findings.get(w.ctx, id)) as Finding;
      const cancelAt = dir.log.indexOf(`cancel ${workflowIds.fixWatch(id)}`);
      const firstDaemonSignal = dir.log.findIndex((l) => l === `signal packagesReleased ${workflowIds.packageWatch(T)}`);
      expect(cancelAt).toBeGreaterThan(firstDaemonSignal);
      expect(dir.signals).toContainEqual({ workflowId: workflowIds.lifecycle(id), name: 'reobserved', arg: { priority: f.priority } });
    }
    expect(await statesOf(w, ids.filter((x) => x !== done))).toEqual(Array(5).fill('AFFECTED'));

    // Second run: nothing left to hand over.
    expect(await handover.handOverFixWatches(T, AT)).toEqual({ daemonRunning: true, cancelled: 0, kept: 2, gone: 0, packagesSignalled: 0 });
  });

  it('cancels nothing if the daemon stops before it was told about the packages', async () => {
    const { dir, handover } = await setup();
    dir.running.add(workflowIds.packageWatch(T));
    const real = dir.signal.bind(dir);
    dir.signal = async (t, id, name, arg) => (id === workflowIds.packageWatch(T) ? 'not_found' : real(t, id, name, arg));
    await expect(handover.handOverFixWatches(T, AT)).rejects.toThrow(/daemon stopped/);
    expect(dir.log.some((l) => l.startsWith('cancel'))).toBe(false);
  });
});
