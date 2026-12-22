import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { Asset, GitHubClient, Target, TenantContext } from '@cvecatcher/contracts';
import { fixedClock, RecordingLogger, sampleAsset, sampleSbom, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
// The client lives in platform-core/src/github; the platform-core barrel export is integrator wiring.
import { GitHubDependencyGraphClient } from '../../../platform-core/src/github/dependency-graph.js';
import {
  compareWithExisting,
  DependencyGraphSbomFinder,
  discoverExistingSboms,
  externalEvidenceOf,
  isSbomFilePath,
  learningItemsOf,
  packageIdentity,
  ReleaseAssetSbomFinder,
  RepoFileSbomFinder,
  type ExistingSbomFinder,
} from '../../src/upload/index.js';

const API = 'https://api.github.com';
const TOKEN = 'ghs_' + 'c'.repeat(36);
const logger = new RecordingLogger();
const ctx: TenantContext = { ...tenantContext('t-acme'), logger };
const target: Target = sampleTarget({ ref: 'acme/payments' });
const NOW = '2026-12-02T08:00:00.000Z';

const GRAPH_SPDX = {
  spdxVersion: 'SPDX-2.3',
  SPDXID: 'SPDXRef-DOCUMENT',
  creationInfo: { created: '2026-12-01T09:00:00Z', creators: ['Tool: GitHub.com-Dependency-Graph'] },
  documentDescribes: ['SPDXRef-root'],
  packages: [
    { SPDXID: 'SPDXRef-root', name: 'com.github.acme/payments', versionInfo: 'main', externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:github/acme/payments@main' }] },
    { SPDXID: 'SPDXRef-lodash', name: 'npm:lodash', versionInfo: '4.17.21', externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:npm/lodash@4.17.21' }] },
    { SPDXID: 'SPDXRef-requests', name: 'pip:requests', versionInfo: '2.31.0', externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:pypi/requests@2.31.0' }] },
    { SPDXID: 'SPDXRef-express', name: 'npm:express', versionInfo: '4.18.2', externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:npm/express@4.18.2' }] },
  ],
  relationships: [
    { spdxElementId: 'SPDXRef-root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-lodash' },
    { spdxElementId: 'SPDXRef-root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-requests' },
    { spdxElementId: 'SPDXRef-root', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-express' },
  ],
};
const RELEASE_CDX = { bomFormat: 'CycloneDX', specVersion: '1.5', metadata: { tools: [{ name: 'syft', version: '1.18.1' }] }, components: [{ 'bom-ref': 'a', type: 'library', name: 'left-pad', version: '1.3.0', purl: 'pkg:npm/left-pad@1.3.0' }] };

function graphClient(recordings: ConstructorParameters<typeof RecordedHttpClient>[0]) {
  return new GitHubDependencyGraphClient({ http: new RecordedHttpClient(recordings), auth: { installationToken: async () => TOKEN }, clock: fixedClock(NOW) });
}

const recordings = {
  [`GET ${API}/repos/acme/payments/dependency-graph/sbom`]: { body: { sbom: GRAPH_SPDX } },
  [`GET ${API}/repos/acme/payments/releases?per_page=3`]: {
    body: [
      { tag_name: 'v2.0.0', draft: false, assets: [{ id: 7, name: 'payments-2.0.0.cdx.json', size: 300 }, { id: 8, name: 'payments-2.0.0.spdx', size: 100 }] },
      { tag_name: 'v1.0.0', draft: false, assets: [{ id: 5, name: 'bom.json', size: 300 }] },
    ],
  },
  [`GET ${API}/repos/acme/payments/releases/assets/7`]: { body: RELEASE_CDX },
  [`GET ${API}/repos/acme/payments/releases/assets/8`]: { body: 'SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\n' },
};

/** checkoutFiles fake: writes the matching files of an in-memory tree to a temp dir, like GitHubAppClient. */
function fakeGitHub(tree: Record<string, string>): Required<Pick<GitHubClient, 'checkoutFiles'>> & { asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    async checkoutFiles(_ctx, _repo, _ref, match) {
      const dir = await mkdtemp(join(tmpdir(), 'wp133-'));
      const files = [];
      for (const [path, content] of Object.entries(tree)) {
        asked.push(path);
        if (!match(path)) continue;
        await mkdir(dirname(join(dir, path)), { recursive: true });
        await writeFile(join(dir, path), content);
        files.push({ path, blobSha: 'x', size: Buffer.byteLength(content) });
      }
      return { path: dir, commit: 'c'.repeat(40), files, cleanup: () => rm(dir, { recursive: true, force: true }) };
    },
  };
}

const ours = sampleSbom([
  sampleAsset('lodash', '4.17.20'),
  sampleAsset('express', '4.18.2'),
  sampleAsset('django', '4.2', 'pypi', { versionStatus: 'range', location: { targetId: 'tgt-payments', manifestPath: 'requirements.txt', direct: true } }),
] as Asset[]);

describe('SBOM file paths', () => {
  it('matches SBOM conventions and skips test data and third-party trees', () => {
    for (const p of ['bom.json', 'bom.xml', 'app.cdx.json', 'dist/app.spdx.json', 'sbom/backend.json', 'docs/sboms/x/y.json', 'release/app.cyclonedx.xml', 'x.spdx', 'sbom.json'])
      expect(isSbomFilePath(p), p).toBe(true);
    for (const p of ['package.json', 'bomb.json', 'test/fixtures/bom.json', 'node_modules/x/bom.json', 'testdata/app.cdx.json', 'examples/sbom/a.json', 'sbom/readme.md'])
      expect(isSbomFilePath(p), p).toBe(false);
  });
});

describe('existing-SBOM discovery', () => {
  it('finds repo files, the newest release assets and the dependency graph, and names what it could not read', async () => {
    const github = fakeGitHub({ 'bom.json': JSON.stringify(RELEASE_CDX), 'src/main.ts': 'secret source', 'sbom/app.xml': '<bom/>', 'test/bom.json': '{}' });
    const client = graphClient(recordings);
    const finders: ExistingSbomFinder[] = [new RepoFileSbomFinder({ github }), new ReleaseAssetSbomFinder(client), new DependencyGraphSbomFinder(client)];
    const d = await discoverExistingSboms(ctx, target, finders, { generatedAt: NOW });
    expect(d.documents.map((x) => [x.origin, x.locator, x.format])).toEqual([
      ['repo-file', 'bom.json', 'cyclonedx-1.5'],
      ['release-asset', 'v2.0.0/payments-2.0.0.cdx.json', 'cyclonedx-1.5'],
      ['github-dependency-graph', 'dependency-graph', 'spdx-2.3'],
    ]);
    expect(d.notes.map((n) => [n.origin, n.locator, n.kind])).toEqual([
      ['repo-file', 'sbom/app.xml', 'unsupported-format'],
      ['release-asset', 'v2.0.0/payments-2.0.0.spdx', 'unsupported-format'],
    ]);
    // The GitHub repo itself (documentDescribes) is the project, never a component.
    expect(d.documents[2]!.sbom.components.map((a) => a.purl).sort()).toEqual(['pkg:npm/express@4.18.2', 'pkg:npm/lodash@4.17.21', 'pkg:pypi/requests@2.31.0']);
    expect(JSON.stringify(logger.lines)).not.toContain(TOKEN);
    expect(JSON.stringify(logger.lines)).not.toContain('secret source');
  });

  it('reports a disabled dependency graph (404/403) as a note, and a failing finder as an error note', async () => {
    const client = graphClient({ [`GET ${API}/repos/acme/payments/dependency-graph/sbom`]: { status: 404, body: { message: 'Not Found' } } });
    const broken: ExistingSbomFinder = { origin: 'release-asset', find: async () => { throw new TypeError('boom with data'); } };
    const d = await discoverExistingSboms(ctx, target, [new DependencyGraphSbomFinder(client), broken], { generatedAt: NOW });
    expect(d.documents).toEqual([]);
    expect(d.notes).toEqual([
      { origin: 'github-dependency-graph', locator: 'dependency-graph', kind: 'unavailable', detail: 'not-found (HTTP 404)' },
      { origin: 'release-asset', kind: 'error', detail: 'TypeError' },
    ]);
    const forbidden = graphClient({ [`GET ${API}/repos/acme/payments/dependency-graph/sbom`]: { status: 403, body: { message: 'Resource not accessible by integration' } } });
    const d2 = await discoverExistingSboms(ctx, target, [new DependencyGraphSbomFinder(forbidden)], { generatedAt: NOW });
    expect(d2.notes[0]!.detail).toBe('dependency-graph-disabled-or-no-access (HTTP 403)');
  });

  it('skips targets that are not GitHub repositories', async () => {
    const github = fakeGitHub({ 'bom.json': '{}' });
    const d = await discoverExistingSboms(ctx, { ...target, provider: 'gitlab' }, [new RepoFileSbomFinder({ github })], { generatedAt: NOW });
    expect(d).toEqual({ documents: [], notes: [] });
    expect(github.asked).toEqual([]);
  });
});

describe('comparison with our inventory (secondary source, never a replacement)', () => {
  it('surfaces packages only they list and versions that differ as WP-129 learning items', async () => {
    const client = graphClient(recordings);
    const d = await discoverExistingSboms(ctx, target, [new DependencyGraphSbomFinder(client)], { generatedAt: NOW });
    const before = JSON.stringify(ours);
    const c = compareWithExisting(ours, d.documents);
    expect(JSON.stringify(ours)).toBe(before);
    expect(c.counts).toEqual({ ours: 3, theirs: 3, both: 2, onlyTheirs: 1, onlyOurs: 1, versionDiffers: 1 });
    expect(c.onlyTheirs.map((p) => p.purl)).toEqual(['pkg:pypi/requests@2.31.0']);
    expect(learningItemsOf(c)).toEqual([
      { source: 'existing-sbom', cause: 'package-missing', targetId: 'tgt-payments', identity: 'pypi:requests', name: 'requests', ecosystem: 'pypi', purl: 'pkg:pypi/requests@2.31.0', theirVersion: '2.31.0', evidence: [{ origin: 'github-dependency-graph', locator: 'dependency-graph' }] },
      { source: 'existing-sbom', cause: 'version-differs', targetId: 'tgt-payments', identity: 'npm:lodash', name: 'lodash', ecosystem: 'npm', purl: 'pkg:npm/lodash@4.17.21', theirVersion: '4.17.21', ourVersions: ['4.17.20'], evidence: [{ origin: 'github-dependency-graph', locator: 'dependency-graph' }] },
    ]);
    expect(externalEvidenceOf(c).onlyInExternal).toEqual([{ name: 'requests', version: '2.31.0', ecosystem: 'pypi', purl: 'pkg:pypi/requests@2.31.0', origins: ['github-dependency-graph'] }]);
  });

  it('identifies packages across naming conventions', () => {
    expect(packageIdentity({ ecosystem: 'pypi', name: 'Django_REST', purl: 'pkg:pypi/django-rest@1' })).toBe('pypi:django-rest');
    expect(packageIdentity({ name: 'x', purl: 'pkg:githubactions/actions/checkout@v4' })).toBe('purl:githubactions/actions/checkout');
    expect(packageIdentity({ name: 'zlib', cpe: 'cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*' })).toBe('cpe:zlib:zlib');
  });
});
