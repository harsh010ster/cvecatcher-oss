/** CheckFixAvailability attaches a FixRecipe built from the adapter's where-to-fix methods and the repository files. */
import { describe, expect, it } from 'vitest';
import type { GitHubClient, TenantContext } from '@cvecatcher/contracts';
import { buildFakeWorld } from '@cvecatcher/testkit';
import { createWatchActivities } from '../../src/index.js';
import { seedFinding, watchDeps } from '../helpers.js';

const AT = '2026-11-28T12:00:00.000Z';

describe('checkFixAvailability recipe', () => {
  it('direct npm finding attributed to the lockfile: the declaring package.json, its line (from the adapter), the command', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const npm = w.ecosystems.get('npm');
    // The optional method ecosystems' withWhereToFix adds; the fake adapter does not have it.
    Object.assign(npm, { declarationLines: (_p: string, c: string) => new Map(c.split('\n').map((l, i) => [/"([^"]+)":/.exec(l)?.[1] ?? '', i + 1] as [string, number]).filter(([n]) => n)) });
    const lock = f.asset.location.manifestPath!;
    expect(lock).toMatch(/package-lock\.json$/);
    const dir = lock.includes('/') ? lock.slice(0, lock.lastIndexOf('/')) : '';
    const manifest = dir ? `${dir}/package.json` : 'package.json';
    const github = {
      readFile: async (_c: TenantContext, _r: string, path: string) => (path === manifest ? '{\n  "dependencies": {\n    "lodash": "^4.17.0"\n  }\n}' : null),
    } as unknown as GitHubClient;
    const a = createWatchActivities(watchDeps(w, { manifests: { targets: w.inventory.targets, github, sboms: w.inventory.sboms } }));
    const fix = await a.checkFixAvailability(w.tenantId, f.id, AT);
    expect(fix!.recipe).toEqual({ kind: 'direct', file: manifest, line: 3, commands: ['npm install lodash@4.17.21'], workingDir: dir, changes: [manifest, lock], withinRange: true });
  });

  it('without repository access the recipe still says what to run (no line)', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const a = createWatchActivities(watchDeps(w));
    const fix = await a.checkFixAvailability(w.tenantId, f.id, AT);
    expect(fix!.recipe).toMatchObject({ kind: 'direct', commands: ['npm install lodash@4.17.21'] });
    expect(fix!.recipe!.line).toBeUndefined();
  });
});
