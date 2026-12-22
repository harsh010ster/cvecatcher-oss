import type { Advisory, EcosystemAdapter, Finding, FindingState, FixCandidate } from '@cvecatcher/contracts';
import { findingId } from '@cvecatcher/contracts';
import { buildFakeWorld, FIXTURE_NOW, type FakeWorld, type FakeWorldOptions, type RepoFixtureKey } from '@cvecatcher/testkit';
import { createWatchActivities, type WatchActivityDeps } from '../src/index.js';

/** Seeds one finding for the fixture repo (via the real matcher fake) in the given state. */
export async function seedFinding(w: FakeWorld, repo: RepoFixtureKey = 'node-lodash', state: FindingState = 'AFFECTED'): Promise<Finding> {
  const t = w.tenantId;
  const target = w.repos.find((r) => r.key === repo)!.target;
  const [c] = await w.activities.matchTarget(t, target.id, 'all');
  if (!c) throw new Error(`no candidate for ${repo}`);
  const advisory = (await w.advisories.store.get(c.advisoryId))!;
  const owner = await w.activities.resolveOwner(t, c.asset, target.id);
  const finding: Finding = {
    id: findingId(t, c.advisoryId, c.asset.id, owner.teamId), tenantId: t, advisoryId: c.advisoryId, aliases: [...advisory.aliases].sort(),
    asset: c.asset, targetRef: target.ref, owner, state, priority: await w.activities.scoreCandidate(t, c), createdAt: FIXTURE_NOW, updatedAt: FIXTURE_NOW,
  };
  await w.platform.findings.upsert(w.ctx, finding);
  return finding;
}

/**
 * Wraps a registry adapter so that "no fix exists yet" until `release()` is called (the registry publishes the fix).
 * Records every minimalSafeUpgrade call.
 */
export class GatedAdapter implements EcosystemAdapter {
  released = false;
  /** Auto-release on this call number (1-based), e.g. 5 = "the fix appears on the 5th registry check". */
  releaseOnCall: number | null = null;
  readonly calls: { packageName: string; now: string; constraint?: string; others: string[] }[] = [];
  constructor(private readonly inner: EcosystemAdapter) {}
  get key() { return this.inner.key; }
  release() { this.released = true; }
  parseManifest(...a: Parameters<EcosystemAdapter['parseManifest']>) { return this.inner.parseManifest(...a); }
  listVersions(name: string) { return this.inner.listVersions(name); }
  releaseNotes(name: string, from: string, to: string) { return this.inner.releaseNotes(name, from, to); }
  async minimalSafeUpgrade(i: { packageName: string; currentVersion: string; constraint?: string; advisory: Advisory; otherAdvisories: Advisory[]; now: string }): Promise<FixCandidate | null> {
    this.calls.push({ packageName: i.packageName, now: i.now, ...(i.constraint ? { constraint: i.constraint } : {}), others: i.otherAdvisories.map((a) => a.id) });
    if (this.releaseOnCall !== null && this.calls.length >= this.releaseOnCall) this.released = true;
    return this.released ? this.inner.minimalSafeUpgrade(i) : null;
  }
}

export function watchDeps(w: FakeWorld, overrides: Partial<WatchActivityDeps> = {}): WatchActivityDeps {
  return {
    findings: w.platform.findings,
    advisories: w.advisories.store,
    ecosystems: w.ecosystems,
    releaseRisk: w.ai.releaseRisk,
    context: async (t) => w.ctxFor(t),
    ...overrides,
  };
}

export interface WatchFixture {
  w: FakeWorld;
  finding: Finding;
  npm: GatedAdapter;
  /** Real Watch activities (gated npm adapter) + the fake world's platform & notify activities. */
  activities: Record<string, (...args: never[]) => Promise<unknown>>;
}

export async function watchFixture(opts: FakeWorldOptions & { released?: boolean } = {}): Promise<WatchFixture> {
  const w = await buildFakeWorld({ repos: ['node-lodash'], ...opts });
  const finding = await seedFinding(w);
  w.activityCalls.length = 0; // seeding goes through recorded activities; tests assert on workflow calls only
  const npm = new GatedAdapter(w.ecosystems.get('npm'));
  if (opts.released) npm.release();
  const watch = createWatchActivities(watchDeps(w, { ecosystems: [npm] }));
  const a = w.activities;
  const activities = {
    checkFixAvailability: watch.checkFixAvailability,
    classifyReleaseRisk: watch.classifyReleaseRisk,
    getFinding: a.getFinding, transitionFinding: a.transitionFinding, audit: a.audit, notifyOwner: a.notifyOwner,
  };
  return { w, finding, npm, activities };
}
