import { describe, expect, it } from 'vitest';
import { compareVersions, createTieredResolver, DepsDevEstimator, mavenPins, pipPins, type ResolverSandbox, type UnitOutcome } from '../src/index.js';
import { fakeHttp, testCtx } from './helpers.js';

const BASE = 'https://api.deps.dev/v3/systems';
const node = (name: string, version: string, relation: string) => ({ versionKey: { system: 'PYPI', name, version }, relation });

describe('pins', () => {
  it('reads exact pins from requirements (following -r) and pyproject; ranges are not pins', () => {
    const files = new Map([
      ['svc/requirements.txt', 'Requests[socks]==2.32.3 ; python_version >= "3.8"  # comment\nflask>=3\n-r common/base.txt\n-e .\nhttps://x/y.whl\nurllib3 == 2.2.1 \\\n  --hash=sha256:abc\n'],
      ['svc/common/base.txt', 'Django===4.2.11\n-r ../requirements.txt\n'],
      ['p/pyproject.toml', '[project]\nname = "p"\ndependencies = [\n  "httpx==0.27.0",\n  \'anyio>=4\',\n]\n'],
    ]);
    expect(pipPins('svc/requirements.txt', files).map((p) => `${p.name}@${p.version}@${p.manifestPath}`)).toEqual([
      'requests@2.32.3@svc/requirements.txt', 'django@4.2.11@svc/common/base.txt', 'urllib3@2.2.1@svc/requirements.txt',
    ]);
    expect(pipPins('p/pyproject.toml', files).map((p) => `${p.name}@${p.version}`)).toEqual(['httpx@0.27.0']);
  });

  it('reads literal Maven versions outside dependencyManagement/build, resolving same-POM properties, skipping test scope', () => {
    const pom = `<project><parent><groupId>p</groupId><artifactId>parent</artifactId><version>1</version></parent>
      <properties><jackson.version>2.17.0</jackson.version></properties>
      <dependencyManagement><dependencies><dependency><groupId>m</groupId><artifactId>managed</artifactId><version>9</version></dependency></dependencies></dependencyManagement>
      <dependencies>
        <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>\${jackson.version}</version></dependency>
        <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.9</version></dependency>
        <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency>
        <dependency><groupId>x</groupId><artifactId>noversion</artifactId></dependency>
        <dependency><groupId>x</groupId><artifactId>unknownprop</artifactId><version>\${nope}</version></dependency>
        <!-- <dependency><groupId>c</groupId><artifactId>commented</artifactId><version>1</version></dependency> -->
      </dependencies>
      <build><plugins><plugin><dependencies><dependency><groupId>b</groupId><artifactId>plugin-dep</artifactId><version>1</version></dependency></dependencies></plugin></plugins></build></project>`;
    expect(mavenPins('pom.xml', pom).map((p) => `${p.name}@${p.version}`)).toEqual(['com.fasterxml.jackson.core:jackson-databind@2.17.0', 'org.slf4j:slf4j-api@2.0.9']);
  });

  it('orders versions numerically', () => {
    expect(['1.10.0', '1.9.2', '1.10', '2.0.0rc1', '1.9.10'].sort(compareVersions)).toEqual(['1.9.2', '1.9.10', '1.10', '1.10.0', '2.0.0rc1']);
  });
});

describe('DepsDevEstimator', () => {
  const unit = { tool: 'pip' as const, root: '', manifest: 'requirements.txt' };
  const files = [{ path: 'requirements.txt', content: 'requests==2.31.0\nhttpx==0.27.0\nflask>=3\n' }];
  const http = fakeHttp({
    [`${BASE}/pypi/packages/requests/versions/2.31.0:dependencies`]: { status: 200, body: { nodes: [node('requests', '2.31.0', 'SELF'), node('urllib3', '2.0.7', 'DIRECT'), node('idna', '3.4', 'DIRECT')], edges: [{ fromNode: 0, toNode: 1 }, { fromNode: 0, toNode: 2 }] } },
    [`${BASE}/pypi/packages/httpx/versions/0.27.0:dependencies`]: { status: 200, body: { nodes: [node('httpx', '0.27.0', 'SELF'), node('anyio', '4.3.0', 'DIRECT'), node('idna', '3.7', 'INDIRECT')], edges: [{ fromNode: 0, toNode: 1 }, { fromNode: 1, toNode: 2 }] } },
  });

  it('estimates the graph of pinned direct dependencies (highest version wins), labelled estimated', async () => {
    const o = await new DepsDevEstimator({ http }).estimate(testCtx(), unit, files);
    expect(o).toMatchObject({ status: 'resolved', label: 'estimated', tool: 'deps.dev v3', notes: [] });
    const pk = o.status === 'resolved' ? o.packages : [];
    expect(pk.map((p) => `${p.name}@${p.version}:${p.direct}`)).toEqual(['anyio@4.3.0:false', 'httpx@0.27.0:true', 'idna@3.7:false', 'requests@2.31.0:true', 'urllib3@2.0.7:false']);
    expect(pk.find((p) => p.name === 'idna')?.introducedBy).toEqual([['requests@2.31.0']]); // shortest chain
    expect(pk.find((p) => p.name === 'urllib3')?.introducedBy).toEqual([['requests@2.31.0']]);
  });

  it('sends only public coordinates to deps.dev', async () => {
    const h = fakeHttp({});
    await new DepsDevEstimator({ http: h }).estimate(testCtx(), unit, files);
    expect(h.urls.sort()).toEqual([`${BASE}/pypi/packages/httpx/versions/0.27.0:dependencies`, `${BASE}/pypi/packages/requests/versions/2.31.0:dependencies`]);
  });

  it('names what it cannot do', async () => {
    const e = new DepsDevEstimator({ http: fakeHttp({}) });
    expect(await e.estimate(testCtx(), unit, [{ path: 'requirements.txt', content: 'flask>=3\n' }])).toMatchObject({ status: 'failed', reason: 'no-pinned-direct' });
    expect(await e.estimate(testCtx(), unit, files)).toMatchObject({ status: 'failed', reason: 'estimate-failed' });
    expect(await e.estimate(testCtx(), { tool: 'gradle', root: '', manifest: 'build.gradle' }, [])).toMatchObject({ status: 'failed', reason: 'disabled' });
  });

  it('Maven pins go to the maven system with group:artifact names', async () => {
    const h = fakeHttp({ [`${BASE}/maven/packages/org.slf4j%3Aslf4j-api/versions/2.0.9:dependencies`]: { status: 200, body: { nodes: [{ versionKey: { name: 'org.slf4j:slf4j-api', version: '2.0.9' }, relation: 'SELF' }] } } });
    const o = await new DepsDevEstimator({ http: h }).estimate(testCtx(), { tool: 'maven', root: '', manifest: 'pom.xml' }, [{ path: 'pom.xml', content: '<project><dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.9</version></dependency></dependencies></project>' }]);
    expect(o).toMatchObject({ status: 'resolved', packages: [{ purl: 'pkg:maven/org.slf4j/slf4j-api@2.0.9', direct: true }] });
  });
});

describe('createTieredResolver', () => {
  const files = [{ path: 'requirements.txt', content: 'requests==2.31.0\n' }, { path: 'pom.xml', content: '<project/>' }];
  const sandboxWith = (f: (u: { tool: string }) => UnitOutcome['status']): ResolverSandbox => ({
    key: 'fake',
    resolve: async (_c, unit) => (f(unit) === 'resolved' ? { unit, status: 'resolved', label: 'resolved', tool: 'uv 1.0', packages: [], notes: [] } : { unit, status: 'failed', reason: 'network-blocked', detail: 'private index' }),
  });
  const estimator = { key: 'est', estimate: async (_c: unknown, unit: never) => ({ unit, status: 'resolved' as const, label: 'estimated' as const, tool: 'deps.dev v3', packages: [], notes: [] }) };

  it('sandbox first; estimate when it fails (noting why); gap when both fail', async () => {
    const r = createTieredResolver({ sandbox: sandboxWith((u) => (u.tool === 'pip' ? 'resolved' : 'failed')), estimator });
    const out = await r.resolveAll(testCtx(), files);
    expect(out.map((o) => `${o.unit.tool}:${o.status}:${o.status === 'resolved' ? o.label : o.reason}`)).toEqual(['maven:resolved:estimated', 'pip:resolved:resolved']);
    expect(out[0]?.status === 'resolved' && out[0].notes).toEqual(['sandbox: network-blocked (private index)']);

    const none = createTieredResolver({ sandbox: sandboxWith(() => 'failed'), estimator: null });
    expect((await none.resolveAll(testCtx(), files)).map((o) => o.status === 'failed' && `${o.reason}|${o.detail}`)).toEqual([
      'network-blocked|sandbox: network-blocked (private index)', 'network-blocked|sandbox: network-blocked (private index)',
    ]);
  });

  it('off by default: no sandbox, no estimator = every unlocked build is a named gap', async () => {
    const out = await createTieredResolver({}).resolveAll(testCtx(), files);
    expect(out).toEqual([
      { unit: { tool: 'maven', root: '', manifest: 'pom.xml' }, status: 'failed', reason: 'disabled', detail: 'resolution is off for this workspace' },
      { unit: { tool: 'pip', root: '', manifest: 'requirements.txt' }, status: 'failed', reason: 'disabled', detail: 'resolution is off for this workspace' },
    ]);
  });

  it('a throwing sandbox is a gap, not a crash', async () => {
    const boom: ResolverSandbox = { key: 'boom', resolve: async () => { throw new Error('daemon exploded'); } };
    const out = await createTieredResolver({ sandbox: boom }).resolveAll(testCtx(), [files[0]!]);
    expect(out).toMatchObject([{ status: 'failed', reason: 'sandbox-unavailable' }]);
  });
});
