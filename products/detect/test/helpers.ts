import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { DependencyTrackClient, GitHubClient, Sbom, Target, TenantContext } from '@cvecatcher/contracts';
import { copyRepoFixture, repoFixtures, type FakeWorld } from '@cvecatcher/testkit';
import { createDetectActivities, type DetectActivityDeps } from '../src/index.js';

/** GitHubClient whose checkout materializes the fixture repo (by target ref) into a temp dir. */
export class FixtureCheckoutGitHub implements GitHubClient {
  readonly checkouts: { repo: string; ref: string }[] = [];
  constructor(private readonly inner: GitHubClient) {}
  readFile(ctx: TenantContext, repo: string, path: string, ref?: string) { return this.inner.readFile(ctx, repo, path, ref); }
  listRepoTeams(ctx: TenantContext, repo: string) { return this.inner.listRepoTeams(ctx, repo); }
  mergePullRequest(ctx: TenantContext, repo: string, n: number, m: 'squash' | 'merge') { return this.inner.mergePullRequest(ctx, repo, n, m); }
  async checkout(_ctx: TenantContext, repo: string, ref: string) {
    this.checkouts.push({ repo, ref });
    const fixture = repoFixtures().find((r) => r.target.ref === repo);
    if (!fixture) throw new Error(`no fixture repo ${repo}`);
    const dir = mkdtempSync(join(tmpdir(), 'vc-detect-checkout-'));
    copyRepoFixture(fixture.key, dir);
    return { path: dir, cleanup: async () => rmSync(dir, { recursive: true, force: true }) };
  }
}

/** Records pushVex options (the contracts fake drops them). */
export class RecordingDependencyTrack implements DependencyTrackClient {
  readonly vex: { target: string; json: string; sourceRevision?: string }[] = [];
  readonly uploads: { target: string; sbomId: string }[] = [];
  async uploadSbom(_c: TenantContext, t: Target, s: Sbom) { this.uploads.push({ target: t.id, sbomId: s.id }); return { projectUuid: `dt-${t.id}` }; }
  async pushVex(_c: TenantContext, t: Target, json: string, opts?: { sourceRevision?: string }) {
    this.vex.push({ target: t.id, json, ...(opts?.sourceRevision ? { sourceRevision: opts.sourceRevision } : {}) });
  }
}

export function depsFromWorld(world: FakeWorld, over: Partial<DetectActivityDeps> = {}): DetectActivityDeps & { github: FixtureCheckoutGitHub; dependencyTrack: RecordingDependencyTrack } {
  return {
    contextFor: async (t) => world.ctxFor(t),
    clock: world.clock,
    tenants: world.platform.tenants,
    advisories: world.advisories.store,
    targets: world.inventory.targets,
    sboms: world.inventory.sboms,
    findings: world.platform.findings,
    ownership: world.ownership.resolver,
    reachability: world.reachability.list(),
    aiProviders: world.ai.providers,
    redactor: world.ai.redactor,
    verdictCache: world.ai.cache,
    aiCallLog: world.ai.callLog,
    github: new FixtureCheckoutGitHub(world.remediation.github),
    dependencyTrack: new RecordingDependencyTrack(),
    ...over,
  } as DetectActivityDeps & { github: FixtureCheckoutGitHub; dependencyTrack: RecordingDependencyTrack };
}

export function detectActivitiesFor(world: FakeWorld, over: Partial<DetectActivityDeps> = {}) {
  const deps = depsFromWorld(world, over);
  return { deps, activities: createDetectActivities(deps) };
}
