/**
 * Reconcile never hides what it could not read, walks build/ (Go source in grafana pkg/build/wire), and scores
 * testdata/ and fixtures/ manifests as development (grafana pkg/plugins/manager/testdata).
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { ManifestDeclaration, Sbom } from '@cvecatcher/contracts';
import { DEFAULT_SKIP_DIRS, describeManifestError, findManifests, isDevTreePath, reconcileSbom, type ManifestSource } from '../src/reconcile.js';

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});
async function tree(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'vc-reconcile-gaps-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, rel)), { recursive: true });
    await writeFile(join(root, rel), content);
  }
  return root;
}
const empty: Sbom = { id: 's', tenantId: 't', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-11-28T00:00:00Z', generator: { name: 'cdxgen', version: '1' }, sourceRevision: 'abc', components: [] };

/** A go.mod "parser": every `require <name> <version>` line; throws on "BROKEN". */
const goSource: ManifestSource = {
  ecosystem: 'go',
  matches: (p) => /(^|\/)go\.mod$/.test(p),
  parse(relPath, content): ManifestDeclaration[] {
    if (content.includes('BROKEN')) throw Object.assign(new Error(`unexpected token at line 3\n${content}`), { name: 'ManifestParseError' });
    return [...content.matchAll(/^require (\S+) (\S+)$/gm)].map((m) => ({ name: m[1]!, constraint: m[2]!, resolved: m[2]!, direct: true, manifestPath: relPath }));
  },
};

describe('reconcile coverage gaps and dev trees', () => {
  it('walks build/ by default (grafana pkg/build/wire/go.mod)', async () => {
    expect(DEFAULT_SKIP_DIRS.has('build')).toBe(false);
    const root = await tree({ 'pkg/build/wire/go.mod': 'require github.com/google/wire v0.6.0\n', 'node_modules/x/go.mod': 'require a v1.0.0\n' });
    expect((await findManifests({ root, sources: [goSource] })).map((m) => m.relPath)).toEqual(['pkg/build/wire/go.mod']);
    const { sbom } = await reconcileSbom(empty, { root, sources: [goSource] });
    expect(sbom.components.map((c) => `${c.name}@${c.version} ${c.location.manifestPath}`)).toEqual(['github.com/google/wire@v0.6.0 pkg/build/wire/go.mod']);
  });

  it('testdata/ and fixtures/ manifests are development scope', async () => {
    expect(isDevTreePath('pkg/plugins/manager/testdata/test-app-with-backend/go.mod')).toBe(true);
    expect(isDevTreePath('src/fixtures/app/package.json')).toBe(true);
    expect(isDevTreePath('web/__fixtures__/package.json')).toBe(true);
    expect(isDevTreePath('pkg/fixturesmith/go.mod')).toBe(false);
    const root = await tree({ 'pkg/plugins/manager/testdata/app/go.mod': 'require github.com/getkin/kin-openapi v0.146.0\n', 'go.mod': 'require a v1.0.0\n' });
    const { sbom } = await reconcileSbom(empty, { root, sources: [goSource] });
    expect(sbom.components.map((c) => [c.location.manifestPath, c.location.scope])).toEqual([
      ['go.mod', undefined],
      ['pkg/plugins/manager/testdata/app/go.mod', 'development'],
    ]);
  });

  it('a manifest that cannot be parsed or is too large becomes a coverage gap (and still reaches onError)', async () => {
    const root = await tree({ 'a/go.mod': 'module a\n\nBROKEN\n', 'b/go.mod': `require x v1.0.0\n${'/'.repeat(2048)}\n`, 'c/go.mod': 'require c v1.0.0\n' });
    const errors: string[] = [];
    const { sbom, failures } = await reconcileSbom({ ...empty, coverageGaps: ['earlier gap'] }, { root, sources: [goSource], maxFileBytes: 1024, onError: (rel) => errors.push(rel) });
    expect(errors).toEqual(['a/go.mod']);
    expect(failures).toEqual([
      { relPath: 'a/go.mod', reason: 'ManifestParseError: unexpected token at line 3' },
      { relPath: 'b/go.mod', reason: 'larger than the 1024 byte read limit' },
    ]);
    expect(sbom.coverageGaps).toEqual([
      'a/go.mod: could not be read (ManifestParseError: unexpected token at line 3); versions, direct and dev flags from this file are missing',
      'b/go.mod: could not be read (larger than the 1024 byte read limit); versions, direct and dev flags from this file are missing',
      'earlier gap',
    ]);
    expect(sbom.components.map((c) => c.name)).toEqual(['c']);
  });

  it('describeManifestError: first line only, checkout path and credentials removed, bounded', () => {
    expect(describeManifestError(new Error('bad\nsecret file content'), '/work/repo')).toBe('Error: bad');
    expect(describeManifestError(Object.assign(new Error('cannot read /work/repo/x/pnpm-lock.yaml from https://u:p@host/x'), { name: 'ManifestParseError' }), '/work/repo'))
      .toBe('ManifestParseError: cannot read <checkout>/x/pnpm-lock.yaml from https://[REDACTED]@host/x');
    expect(describeManifestError('boom')).toBe('Error: boom');
    expect(describeManifestError(new Error('x'.repeat(500))).length).toBe(160);
  });
});
