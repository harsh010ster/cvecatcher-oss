/**
 * WP-65 acceptance: Maven parent bumps for transitive findings, planned from recorded Maven Central / deps.dev
 * responses and OSV records (fixtures/maven, see maven-fixtures.ts for re-recording). Hermetic.
 */
import { afterAll, describe, expect, it } from 'vitest';
import type { Advisory, EcosystemAdapter, Finding, FixCandidate, PackageVersion, VersionScheme } from '@cvecatcher/contracts';
import { sampleAsset, sampleFinding } from '@cvecatcher/contracts/fakes';
// Test-only: the real Maven adapter and resolver (apps/worker injects them in production; Watch never imports them).
import { MavenAdapter } from '../../../../packages/ecosystems/src/maven/adapter.js';
import {
  createMavenSubtreeCache, createMavenSubtreeMetadata, resolveMavenProjectGraph,
} from '../../../../packages/ecosystems/src/maven/resolve.js';
import { planMavenParent, planMavenParentBump, type MavenParentMetadata, type MavenProjectGraph } from '../../src/remediation/maven-parent.js';
import type { PlanInput, WatchRemediationDeps } from '../../src/index.js';
import { caseAdvisories, caseHttp, fixtureText } from './maven-fixtures.js';
import { mavenScheme, memoryLogger } from './helpers.js';

const NOW = '2026-11-29T00:00:00.000Z';
const noSleep = async () => {};

function transitive(name: string, version: string, advisoryId: string, manifestPath = 'pom.xml'): Finding {
  const asset = sampleAsset(name, version, 'maven', { location: { targetId: 'tgt-maven', manifestPath, direct: false, scope: 'runtime' } });
  return { ...sampleFinding(asset), advisoryId };
}

/** A recorded case: real adapter + resolver over one HTTP recording and one OSV snapshot. */
function recordedCase(caseName: string) {
  const http = caseHttp(caseName);
  const advisories = caseAdvisories(caseName);
  const adapter = new MavenAdapter({ http, scheme: mavenScheme });
  const compare = (a: string, b: string) => mavenScheme.compare(a, b);
  const metadataFor = (opts: { graph: boolean }): MavenParentMetadata => {
    const cache = createMavenSubtreeCache();
    return {
      versions: (n) => adapter.listVersions(n),
      ...createMavenSubtreeMetadata({ http, compare, cache }),
      ...(opts.graph ? { projectGraph: (m: string, rf: (p: string) => Promise<string | null>) => resolveMavenProjectGraph(m, rf, { http, compare, cache, sleep: noSleep }) } : {}),
    };
  };
  async function plan(o: { asset: string; version: string; advisoryId: string; pom: string; graph?: boolean }) {
    await advisories.ensure(o.advisoryId);
    const advisory = advisories.all().find((a) => a.id === o.advisoryId);
    if (!advisory) throw new Error(`no recorded advisory ${o.advisoryId}`);
    const finding = transitive(o.asset, o.version, o.advisoryId);
    const fix = await adapter.minimalSafeUpgrade({ packageName: o.asset, currentVersion: o.version, advisory, otherAdvisories: [], now: NOW });
    if (!fix) throw new Error('the vulnerable artifact itself has no fix');
    const log = memoryLogger();
    const pom = fixtureText(o.pom);
    const input: PlanInput = { finding, advisory, adapter, advisories, fix, now: NOW, log, readFile: async (p) => (p === 'pom.xml' ? pom : null) };
    const deps: WatchRemediationDeps = { schemes: [mavenScheme], metadata: (e) => (e === 'maven' ? metadataFor({ graph: o.graph ?? true }) : undefined) };
    return { plain: fix, log, ...(await planMavenParent(input, fix, deps, mavenScheme)) };
  }
  return { http, advisories, plan, save: async () => { http.save(); await advisories.save(); } };
}

describe('dogfood dd-trace-java: okio 1.17.5 via moshi 1.11.0 (CVE-2023-3635)', () => {
  const c = recordedCase('dd-trace-java-okio');
  afterAll(() => c.save());
  const okio = { asset: 'com.squareup.okio:okio', version: '1.17.5', advisoryId: 'GHSA-w33c-445m-f8w7', pom: 'dd-trace-java-moshi.pom.xml' };

  it('bumps moshi to 1.15.1: 1.12.0-1.15.0 still resolve okio 2.10.0, 1.15.1 moves to okio-jvm 3.7.0', async () => {
    const { fix: fixed, outcome, log } = await c.plan(okio);
    // targetVersion stays the artifact's own fixed version (the override, today's fix); parent is the better change.
    expect(fixed.parent).toEqual({ name: 'com.squareup.moshi:moshi', currentVersion: '1.11.0', targetVersion: '1.15.1', bump: 'minor' });
    expect(fixed.targetVersion).toBe('1.17.6');
    expect(fixed.withinConstraint).toBe(false); // a plain version: the declaration must be edited
    expect(outcome).toMatchObject({ kind: 'parent-bump', parent: 'com.squareup.moshi:moshi', from: '1.11.0', to: '1.15.1' });
    if (outcome.kind !== 'parent-bump') throw new Error('unreachable');
    expect(outcome.rejected).toEqual(
      ['1.12.0', '1.13.0', '1.14.0', '1.15.0'].map((version) => ({ version, reason: 'resolves com.squareup.okio:okio@2.10.0' })),
    );
    expect(log.lines.find((l) => l.msg === 'maven parent bump planned')?.fields).toMatchObject({ parent_to: '1.15.1', parent_bump: 'minor' });
  });

  it('probing the manifest (no project graph) finds the same parent and target', async () => {
    const { fix, outcome } = await c.plan({ ...okio, graph: false });
    expect(outcome.kind).toBe('parent-bump');
    expect(fix.parent?.targetVersion).toBe('1.15.1');
  });

  it('checks the new subtree for advisories it did not have before (okio-jvm, kotlin-stdlib*)', async () => {
    await c.plan(okio);
    expect([...new Set(c.advisories.asked)]).toEqual(expect.arrayContaining(['com.squareup.okio:okio-jvm', 'org.jetbrains.kotlin:kotlin-stdlib', 'com.squareup.moshi:moshi']));
  });

  it('a project dependencyManagement pin of okio keeps the override, and says so', async () => {
    const { fix, outcome, log } = await c.plan({ ...okio, pom: 'dd-trace-java-moshi-managed.pom.xml' });
    expect(fix.parent).toBeUndefined();
    expect(fix.targetVersion).toBe('1.17.6');
    expect(outcome).toMatchObject({ kind: 'override', reason: 'managed-by-project' });
    expect(log.lines.some((l) => l.msg.startsWith('maven parent bump: keeping the dependencyManagement override') && l.fields?.reason === 'managed-by-project')).toBe(true);
  });
});

describe('no parent bump exists: commons-collections 3.2.1 via velocity 1.7 (last release)', () => {
  const c = recordedCase('velocity-commons-collections');
  afterAll(() => c.save());

  it('falls back to the dependencyManagement override of commons-collections and says why', async () => {
    const { fix, outcome, log } = await c.plan({
      asset: 'commons-collections:commons-collections', version: '3.2.1', advisoryId: 'GHSA-fjq5-5j5f-mvxh', pom: 'velocity.pom.xml',
    });
    expect(fix.parent).toBeUndefined();
    expect(fix.targetVersion).toBe('3.2.2');
    expect(outcome).toMatchObject({ kind: 'override', reason: 'no-parent-version', parents: ['org.apache.velocity:velocity'] });
    if (outcome.kind === 'override') expect(outcome.detail).toBe('org.apache.velocity:velocity@1.7 is its latest release');
    expect(log.lines.find((l) => l.msg.startsWith('maven parent bump: keeping'))?.fields).toMatchObject({ reason: 'no-parent-version' });
  });
});

// ---------------------------------------------------------------- rules, on in-memory metadata (no HTTP)

const ASSET = 'org.example:vuln';
const ADV: Advisory = {
  id: 'GHSA-test-vuln', aliases: ['CVE-2099-0001'], sources: ['osv'], summary: '', published: NOW, modified: NOW, cvss: [], references: [],
  affected: [{ ecosystem: 'maven', packageName: ASSET, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }],
};

function memAdapter(versions: Record<string, string[]>, pom: string): EcosystemAdapter {
  const real = new MavenAdapter({ http: { request: async () => ({ status: 404, headers: {}, body: new Uint8Array() }) }, scheme: mavenScheme });
  return {
    key: 'maven',
    parseManifest: (p, t) => real.parseManifest(p, t ?? pom),
    listVersions: async (n): Promise<PackageVersion[]> => (versions[n] ?? []).map((version) => ({ version })),
    releaseNotes: async () => '',
    minimalSafeUpgrade: async () => null,
  };
}

const memPom = (deps: string, extra = '') => `<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>app</artifactId><version>1</version>${extra}<dependencies>${deps}</dependencies></project>`;
const dep = (g: string, a: string, v: string) => `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId><version>${v}</version></dependency>`;

async function memPlan(o: {
  trees: Record<string, Record<string, string>>;
  versions: Record<string, string[]>;
  pom: string;
  advisories?: Advisory[];
  files?: Record<string, string>;
  scheme?: VersionScheme;
}) {
  const adapter = memAdapter(o.versions, o.pom);
  const metadata: MavenParentMetadata = {
    versions: (n) => adapter.listVersions(n),
    resolveSubtree: async (n, v) => (o.trees[`${n}@${v}`] ? new Map(Object.entries(o.trees[`${n}@${v}`]!)) : null),
  };
  const fix: FixCandidate = { currentVersion: '1.0.0', targetVersion: '2.0.0', bump: 'major', fixedVersions: ['2.0.0'], remainingAdvisories: [], withinConstraint: false, foundAt: NOW };
  const files: Record<string, string> = { 'pom.xml': o.pom, ...o.files };
  const log = memoryLogger();
  const all = o.advisories ?? [];
  const input: PlanInput = {
    finding: transitive(ASSET, '1.0.0', ADV.id), advisory: ADV, adapter, fix, now: NOW, log,
    advisories: { query: async (q) => ('packageName' in q ? all.filter((a) => a.affected.some((r) => r.packageName === q.packageName)) : []) },
    readFile: async (p) => files[p] ?? null,
  };
  const deps: WatchRemediationDeps = { schemes: [mavenScheme], metadata: () => metadata };
  return { ...(await planMavenParent(input, fix, deps, o.scheme ?? mavenScheme)), log, input, deps };
}

describe('maven parent planning rules', () => {
  it('several direct dependencies resolving a vulnerable copy: no single bump, override', async () => {
    const r = await memPlan({
      pom: memPom(dep('org.a', 'a', '1.0.0') + dep('org.b', 'b', '1.0.0')),
      trees: { 'org.a:a@1.0.0': { [ASSET]: '1.0.0' }, 'org.b:b@1.0.0': { [ASSET]: '1.5.0' } },
      versions: { 'org.a:a': ['1.0.0', '1.1.0'], 'org.b:b': ['1.0.0'] },
    });
    expect(r.outcome).toMatchObject({ kind: 'override', reason: 'several-parents', parents: ['org.a:a', 'org.b:b'] });
  });

  it('a co-parent that already resolves a safe copy does not block the bump', async () => {
    const r = await memPlan({
      pom: memPom(dep('org.a', 'a', '1.0.0') + dep('org.b', 'b', '1.0.0')),
      trees: { 'org.a:a@1.0.0': { [ASSET]: '1.0.0' }, 'org.a:a@1.1.0': { [ASSET]: '2.0.0' }, 'org.b:b@1.0.0': { [ASSET]: '2.1.0' } },
      versions: { 'org.a:a': ['1.0.0', '1.1.0'], 'org.b:b': ['1.0.0'] },
    });
    expect(r.fix.parent).toMatchObject({ name: 'org.a:a', targetVersion: '1.1.0' });
  });

  it('rejects a candidate whose subtree brings a NEW advisory; an advisory already present is not new', async () => {
    const other = (id: string, name: string, fixed: string): Advisory => ({
      ...ADV, id, aliases: [], affected: [{ ecosystem: 'maven', packageName: name, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }],
    });
    const r = await memPlan({
      pom: memPom(dep('org.a', 'a', '1.0.0')),
      trees: {
        'org.a:a@1.0.0': { [ASSET]: '1.0.0', 'org.old:lib': '1.0.0' },
        'org.a:a@1.1.0': { [ASSET]: '2.0.0', 'org.new:lib': '0.9.0', 'org.old:lib': '1.0.0' }, // new package, vulnerable
        'org.a:a@1.2.0': { [ASSET]: '2.0.0', 'org.old:lib': '1.0.1' }, // still affected by the same old advisory: not new
      },
      versions: { 'org.a:a': ['1.0.0', '1.1.0', '1.2.0'] },
      advisories: [other('GHSA-new', 'org.new:lib', '1.0.0'), other('GHSA-old', 'org.old:lib', '5.0.0')],
    });
    expect(r.fix.parent).toMatchObject({ targetVersion: '1.2.0' });
    if (r.outcome.kind !== 'parent-bump') throw new Error('expected a bump');
    expect(r.outcome.rejected).toEqual([{ version: '1.1.0', reason: 'brings org.new:lib@0.9.0, affected by GHSA-new' }]);
  });

  it('the parent version itself must not gain an advisory', async () => {
    const r = await memPlan({
      pom: memPom(dep('org.a', 'a', '1.0.0')),
      trees: { 'org.a:a@1.0.0': { [ASSET]: '1.0.0' }, 'org.a:a@1.1.0': { [ASSET]: '2.0.0' }, 'org.a:a@1.2.0': { [ASSET]: '2.0.0' } },
      versions: { 'org.a:a': ['1.0.0', '1.1.0', '1.2.0'] },
      advisories: [{ ...ADV, id: 'GHSA-parent', aliases: [], affected: [{ ecosystem: 'maven', packageName: 'org.a:a', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.1.0' }, { fixed: '1.2.0' }] }] }] }],
    });
    expect(r.fix.parent?.targetVersion).toBe('1.2.0');
  });

  it('target or newer: an answer whose newer releases in the same major regress is skipped', async () => {
    const r = await memPlan({
      pom: memPom(dep('org.a', 'a', '1.0.0')),
      trees: {
        'org.a:a@1.0.0': { [ASSET]: '1.0.0' },
        'org.a:a@1.1.0': { [ASSET]: '2.0.0' },
        'org.a:a@1.2.0': { [ASSET]: '1.9.0' }, // regressed
        'org.a:a@2.0.0': {}, // dropped: fixed
      },
      versions: { 'org.a:a': ['1.0.0', '1.1.0', '1.2.0', '2.0.0-RC1', '2.0.0'] },
    });
    expect(r.fix.parent).toMatchObject({ targetVersion: '2.0.0', bump: 'major' });
  });

  it('a version family: the parent target is one every member publishes', async () => {
    const pom = memPom(
      dep('org.a', 'a', '${a.version}') + dep('org.a', 'a-adapters', '${a.version}'),
      '<properties><a.version>1.0.0</a.version></properties>',
    );
    const r = await memPlan({
      pom,
      trees: { 'org.a:a@1.0.0': { [ASSET]: '1.0.0' }, 'org.a:a@1.1.0': { [ASSET]: '2.0.0' }, 'org.a:a@1.1.1': { [ASSET]: '2.0.0' }, 'org.a:a-adapters@1.0.0': {} },
      versions: { 'org.a:a': ['1.0.0', '1.1.0', '1.1.1'], 'org.a:a-adapters': ['1.0.0', '1.1.1'] },
    });
    expect(r.fix.parent).toMatchObject({ name: 'org.a:a', targetVersion: '1.1.1' });
  });

  it('without subtree metadata, the plain fix is kept (and planMavenParentBump has the npm planner shape)', async () => {
    const r = await memPlan({ pom: memPom(dep('org.a', 'a', '1.0.0')), trees: {}, versions: {} });
    const plain = await planMavenParentBump(r.input, r.input.fix!, { schemes: [mavenScheme] }, mavenScheme);
    expect(plain).toBe(r.input.fix);
  });

  it('an unknown parent version or a vulnerable artifact nobody pulls in keeps the override', async () => {
    const r = await memPlan({ pom: memPom(dep('org.a', 'a', '1.0.0')), trees: { 'org.a:a@1.0.0': { 'org.x:y': '1' } }, versions: {} });
    expect(r.outcome).toMatchObject({ kind: 'override', reason: 'parent-not-found' });
  });

  it('uses the project graph when one is given (via + managed), without parsing the manifest', async () => {
    const graph: MavenProjectGraph = {
      packages: [{ name: ASSET, version: '1.0.0', direct: false, via: ['org.a:a'] }, { name: 'org.a:a', version: '1.0.0', direct: true, via: [] }],
      managed: new Map(),
      directs: [{ name: 'org.a:a', version: '1.0.0', exclusions: [['org.z', undefined]] }],
    };
    const seen: unknown[] = [];
    const adapter = memAdapter({ 'org.a:a': ['1.0.0', '1.1.0'] }, '<not xml');
    const metadata: MavenParentMetadata = {
      versions: (n) => adapter.listVersions(n),
      projectGraph: async () => graph,
      resolveSubtree: async (n, v, ctx) => {
        seen.push(ctx?.exclusions);
        return new Map([[ASSET, v === '1.0.0' ? '1.0.0' : '2.0.0']]);
      },
    };
    const fix: FixCandidate = { currentVersion: '1.0.0', targetVersion: '2.0.0', bump: 'major', fixedVersions: ['2.0.0'], remainingAdvisories: [], withinConstraint: false, foundAt: NOW };
    const out = await planMavenParent(
      { finding: transitive(ASSET, '1.0.0', ADV.id), advisory: ADV, adapter, fix, now: NOW, log: memoryLogger(), advisories: { query: async () => [] }, readFile: async () => null },
      fix, { schemes: [mavenScheme], metadata: () => metadata }, mavenScheme,
    );
    expect(out.fix.parent).toMatchObject({ name: 'org.a:a', targetVersion: '1.1.0' });
    expect(seen.every((e) => JSON.stringify(e) === JSON.stringify([['org.z', null]]))).toBe(true);
  });
});
