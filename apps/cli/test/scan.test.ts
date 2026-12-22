/**
 * `scan` passes each direct dependency's declared constraint (package.json beside the lockfile) to the fix
 * lookup, so `withinConstraint` is real in the report. Hermetic: real lockfile readers (inventory 'readers'), git
 * scripted, unzip real, registry and KEV/EPSS responses recorded.
 */
import { copyFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner, HttpClient } from '@cvecatcher/contracts';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { scan } from '../src/scan.js';

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const RESPONSES: Record<string, string | Uint8Array> = {
  [KEV_URL]: JSON.stringify({ dateReleased: '2026-11-28T00:00:00.000Z', vulnerabilities: [] }),
  [EPSS_URL]: gzipSync('#model_version:v2026.06.15,score_date:2026-11-28T00:00:00Z\ncve,epss,percentile\n'),
  'https://registry.npmjs.org/lodash': JSON.stringify({ name: 'lodash', versions: { '4.17.20': {}, '4.17.21': {}, '4.17.22': {} } }),
};
const http: HttpClient = {
  async request(req) {
    const body = RESPONSES[req.url];
    if (body === undefined) return { status: 404, headers: {}, body: new Uint8Array() };
    return { status: 200, headers: {}, body: typeof body === 'string' ? new TextEncoder().encode(body) : body };
  },
};
const runner: CommandRunner = {
  async run(cmd) {
    if (cmd.bin === 'git') return { exitCode: 0, stdout: '0123456789abcdef0123456789abcdef01234567\n', stderr: '' };
    if (cmd.bin === 'unzip') return new NodeCommandRunner().run(cmd);
    throw new Error(`unexpected command ${cmd.bin}`);
  },
};

const lock = (name: string) => JSON.stringify({
  name, version: '1.0.0', lockfileVersion: 3, requires: true,
  packages: {
    '': { name, version: '1.0.0', dependencies: { lodash: name === 'web' ? '4.17.20' : '^4.17.0' } },
    'node_modules/lodash': { version: '4.17.20', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz', integrity: 'sha512-AAAA' },
  },
});

const dirs: string[] = [];
afterEach(async () => { await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true }))); });

describe('scan: declared constraints reach the fix lookup', () => {
  it('^4.17.0 at the root: within; an exact pin in web/: outside (the manifest must be edited)', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-cli-wp64-'));
    dirs.push(root);
    const checkout = join(root, 'repo');
    await mkdir(join(checkout, 'web'), { recursive: true });
    await writeFile(join(checkout, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: { lodash: '^4.17.0' } }));
    await writeFile(join(checkout, 'package-lock.json'), lock('demo'));
    await writeFile(join(checkout, 'web', 'package.json'), JSON.stringify({ name: 'web', version: '1.0.0', dependencies: { lodash: '4.17.20' } }));
    await writeFile(join(checkout, 'web', 'package-lock.json'), lock('web'));
    await mkdir(join(root, 'osv-mirror', 'npm'), { recursive: true });
    await copyFile(new URL('./fixtures/osv-npm-all.zip', import.meta.url), join(root, 'osv-mirror', 'npm', 'all.zip'));

    const r = await scan({
      path: checkout, name: 'acme/demo', dbDir: join(root, 'advdb'), internetFacing: false, environment: 'prod', checkFixes: true,
      refreshEnrichment: false, exclude: [], resolveTransitive: false, log: () => {}, inventory: 'readers',
      deps: { http, runner, now: () => new Date('2026-11-29T12:00:00.000Z'), cdxgenSandbox: false },
    });
    const rows = r.findings.map((f) => [f.asset.manifestPath, f.asset.direct, f.fix?.targetVersion, f.fix?.withinConstraint]);
    expect(rows.sort()).toEqual([
      ['package-lock.json', true, '4.17.21', true],
      ['web/package-lock.json', true, '4.17.21', false],
    ]);
  }, 60_000);

  it('npm workspaces: each member\'s finding takes the member\'s own package.json', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-cli-wp64-ws-'));
    dirs.push(root);
    const checkout = join(root, 'repo');
    await mkdir(join(checkout, 'a'), { recursive: true });
    await mkdir(join(checkout, 'b'), { recursive: true });
    await writeFile(join(checkout, 'package.json'), JSON.stringify({ name: 'ws', private: true, workspaces: ['a', 'b'] }));
    await writeFile(join(checkout, 'a', 'package.json'), JSON.stringify({ name: 'a', version: '1.0.0', dependencies: { lodash: '^4.17.0' } }));
    await writeFile(join(checkout, 'b', 'package.json'), JSON.stringify({ name: 'b', version: '1.0.0', dependencies: { lodash: '4.17.20' } }));
    await writeFile(join(checkout, 'package-lock.json'), JSON.stringify({
      name: 'ws', lockfileVersion: 3, requires: true,
      packages: {
        '': { name: 'ws', workspaces: ['a', 'b'] },
        a: { name: 'a', version: '1.0.0', dependencies: { lodash: '^4.17.0' } },
        b: { name: 'b', version: '1.0.0', dependencies: { lodash: '4.17.20' } },
        'node_modules/a': { resolved: 'a', link: true },
        'node_modules/b': { resolved: 'b', link: true },
        'node_modules/lodash': { version: '4.17.20', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz', integrity: 'sha512-AAAA' },
      },
    }));
    await mkdir(join(root, 'osv-mirror', 'npm'), { recursive: true });
    await copyFile(new URL('./fixtures/osv-npm-all.zip', import.meta.url), join(root, 'osv-mirror', 'npm', 'all.zip'));
    const r = await scan({
      path: checkout, name: 'acme/ws', dbDir: join(root, 'advdb'), internetFacing: false, environment: 'prod', checkFixes: true,
      refreshEnrichment: false, exclude: [], resolveTransitive: false, log: () => {}, inventory: 'readers',
      deps: { http, runner, now: () => new Date('2026-11-29T12:00:00.000Z'), cdxgenSandbox: false },
    });
    expect(r.findings.map((f) => [f.asset.manifestPath, f.asset.direct, f.fix?.targetVersion, f.fix?.withinConstraint]).sort()).toEqual([
      ['a/package.json', true, '4.17.21', true],
      ['b/package.json', true, '4.17.21', false],
    ]);
  }, 60_000);
});
