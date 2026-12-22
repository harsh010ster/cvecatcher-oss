/** The silent-skip detector over the whole golden corpus (see silent-skip.golden-helper.ts). */
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { accountDependencyFiles } from '../src/silent-skip.js';
import { KNOWN_SILENT, goldenCases, goldenSbom } from './silent-skip.golden-helper.js';

const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

const cases = await goldenCases();

describe('silent-skip detector over the golden corpus', () => {
  it('has cases', () => expect(cases.length).toBeGreaterThanOrEqual(17));
  for (const name of cases) {
    it(`${name}: every dependency file is read, a named gap, empty or covered`, async () => {
      const root = await mkdtemp(join(tmpdir(), `vc-silent-${name}-`));
      dirs.push(root);
      const { sbom, files, covered } = await goldenSbom(name, root);
      const accounts = accountDependencyFiles(sbom, files, { covered });
      const silent = accounts.filter((a) => a.status === 'silent').map((a) => a.path);
      if (process.env['SILENT_SKIP_REPORT'] === '1') {
        const counts: Record<string, number> = {};
        for (const a of accounts) counts[a.status] = (counts[a.status] ?? 0) + 1;
        console.info(`silent-skip ${name}: ${JSON.stringify(counts)} ${JSON.stringify(silent)}`);
      }
      expect(silent).toEqual(Object.keys(KNOWN_SILENT[name] ?? {}).sort());
    }, 120_000);
  }
});
