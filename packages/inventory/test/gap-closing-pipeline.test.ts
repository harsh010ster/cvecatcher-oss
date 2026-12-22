/**
 * WP-118 end to end through the real inventory pipeline (CdxgenRepoSource.fromDirectory, readers only, no cdxgen):
 * workflows, Dockerfiles, compose files and vendored JavaScript are inventoried, so the census no longer names them;
 * what still cannot be read is still named; every typed gap carries a fix.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { FakeGitHubClient, RecordingLogger, T, fixedClock, sampleTarget } from '@cvecatcher/contracts/fakes';
import type { TenantContext } from '@cvecatcher/contracts';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { CdxgenRepoSource } from '../src/sources.js';
import { gapFixOf } from '../src/gap-fixes.js';

const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

async function repo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'vc-wp118-'));
  dirs.push(root);
  for (const [p, c] of Object.entries(files)) {
    await mkdir(dirname(join(root, p)), { recursive: true });
    await writeFile(join(root, p), c);
  }
  return root;
}

const FILLER = `\n${'!function(e){"use strict";var t=e.document;return t}(this);\n'.repeat(400)}`;
const FILES = {
  '.github/workflows/ci.yml': 'jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/cache@v4.2.0\n',
  '.github/workflows/local-only.yml': 'jobs:\n  b:\n    steps:\n      - uses: ./.github/actions/x\n',
  'Dockerfile': 'FROM node:10 AS build\nRUN npm ci\nFROM nginx:1.27.3\n',
  'tools/Dockerfile': 'ARG BASE\nFROM ${BASE}\n',
  'docker-compose.yml': 'services:\n  db:\n    image: postgres:16.4\n',
  'static/js/jquery-3.6.0.min.js': `/*! jQuery v3.6.0 | (c) OpenJS Foundation and other contributors | jquery.org/license */${FILLER}`,
  'static/js/jquery.min.js': `/* unknown */${FILLER}`,
  'package.json': '{"dependencies":{"left-pad":"^1.3.0"}}',
};

const ctx = (logger = new RecordingLogger()): TenantContext => ({ tenantId: T, region: 'eu', logger });
const source = (gapReaders?: { actions?: boolean; images?: boolean; vendoredJs?: boolean }) => new CdxgenRepoSource({
  runner: new ScriptedCommandRunner({}), github: new FakeGitHubClient(), clock: fixedClock('2026-11-30T10:00:00.000Z'), cdxgen: false, vendored: false, gapFixes: true,
  ...(gapReaders ? { gapReaders } : {}),
});

describe('gap closing in the inventory pipeline', () => {
  it('inventories workflows, base images and vendored JS; the census keeps naming what it cannot read', async () => {
    const root = await repo(FILES);
    const logger = new RecordingLogger();
    const sbom = await source().fromDirectory(ctx(logger), sampleTarget(), root, '');
    const byPath = (p: string) => sbom.components.filter((c) => c.location.manifestPath === p).map((c) => `${c.name}@${c.version}`).sort();
    expect(byPath('.github/workflows/ci.yml')).toEqual(['actions/cache@v4.2.0', 'actions/checkout@v4']);
    expect(byPath('Dockerfile')).toEqual(['nginx@1.27.3', 'node@10']);
    expect(byPath('docker-compose.yml')).toEqual(['postgres@16.4']);
    expect(byPath('static/js/jquery-3.6.0.min.js')).toEqual(['jquery@3.6.0']);

    const gaps = sbom.coverageGaps ?? [];
    expect(gaps.filter((g) => /workflows|docker-compose\.yml:|^Dockerfile: container/.test(g))).toEqual([]);
    // Still named: a Dockerfile whose image is a variable without default, a jQuery copy without a version, and the
    // package.json without a lockfile (a vendored jquery.min.js below it is not a lockfile).
    expect(gaps).toContain('tools/Dockerfile: container base images are not inventoried yet (1 entry)');
    expect(gaps).toContain('vendored: static/js/jquery.min.js looks like a copy of jQuery, but its version could not be identified (no banner, unknown build)');
    expect(gaps.some((g) => g.startsWith('package.json: no lockfile pins these npm dependencies'))).toBe(true);
    expect(gaps).toContain('Dockerfile: base image node:10 is end of life (Node.js 10, security support ended 2021-04-30); its packages get no fixes');

    // Every typed gap carries "How to close it".
    for (const g of sbom.gaps ?? []) expect(gapFixOf(g), g.detail).toBeDefined();
    expect(logger.lines.find((l) => l.msg === 'sbom generated')?.fields).toMatchObject({ action_refs: 2, image_refs: 3, vendored_js: 1 });
  });

  it('without gapFixes the typed gaps are unchanged (no fix property)', async () => {
    const root = await repo(FILES);
    const sbom = await new CdxgenRepoSource({ runner: new ScriptedCommandRunner({}), github: new FakeGitHubClient(), clock: fixedClock('2026-11-30T10:00:00.000Z'), cdxgen: false, vendored: false })
      .fromDirectory(ctx(), sampleTarget(), root, '');
    expect((sbom.gaps ?? []).some((g) => gapFixOf(g))).toBe(false);
  });

  it('each reader can be turned off, and the census names the files again', async () => {
    const root = await repo(FILES);
    const sbom = await source({ actions: false, images: false, vendoredJs: false }).fromDirectory(ctx(), sampleTarget(), root, '');
    const gaps = sbom.coverageGaps ?? [];
    expect(gaps.some((g) => g.startsWith('.github/workflows/ci.yml: GitHub Actions uses: references'))).toBe(true);
    expect(gaps.some((g) => /^\d+ files: Dockerfile, tools\/Dockerfile: container base images/.test(g))).toBe(true);
    expect(gaps.some((g) => g.startsWith('docker-compose.yml: Docker Compose service images'))).toBe(true);
    expect(sbom.components.filter((c) => c.ecosystem === 'oci' || c.purl?.startsWith('pkg:github/'))).toEqual([]);
  });
});
