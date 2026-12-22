import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { canonicalJson, type CoverageGap, type CoverageSummary } from '@cvecatcher/contracts';
import { coverageStatsFor, safeBasename, safeKey } from '../src/index.js';

const fixture = JSON.parse(readFileSync(new URL('./fixtures/coverage/gaps.json', import.meta.url), 'utf8')) as { summary: CoverageSummary; gaps: CoverageGap[] };
const input = { targetId: 'tgt-1', scanId: 'sbom-1', recordedAt: '2026-11-28T12:00:00.000Z', ...fixture };

describe('coverageStatsFor (pure, content-free)', () => {
  it('keeps counts, kinds, ecosystem keys and basenames only', () => {
    expect(coverageStatsFor(input)).toEqual({
      targetId: 'tgt-1', scanId: 'sbom-1', recordedAt: '2026-11-28T12:00:00.000Z', total: 12, checked: 7,
      byEcosystem: [
        { key: 'maven', total: 3, checked: 2 }, { key: 'npm', total: 5, checked: 5 },
        { key: 'nuget', total: 2, checked: 0 }, { key: 'pkg:github', total: 2, checked: 0 },
      ],
      gaps: [
        { kind: 'parse-error', ecosystem: 'npm', basename: 'package-lock.json', entries: 1, components: 1 },
        // Two conanfile.txt in different directories: one bucket, directories dropped.
        { kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', entries: 2, components: 2 },
        { kind: 'unresolved-version', ecosystem: 'maven', basename: 'pom.xml', entries: 1, components: 1 },
        // count 0 = unknown: counted as 1.
        { kind: 'unsupported-ecosystem', ecosystem: null, basename: null, entries: 1, components: 1 },
        { kind: 'unsupported-ecosystem', ecosystem: 'pkg:github', basename: null, entries: 1, components: 2 },
      ],
    });
  });

  it('never carries details, directories, package or repo names', () => {
    const json = JSON.stringify(coverageStatsFor(input));
    for (const leak of ['acme', 'services', 'libs', 'apps', 'position', 'internal-sdk', 'secret-action', 'detail', 'path']) expect(json).not.toContain(leak);
  });

  it('is byte-identical for identical input, whatever the order', () => {
    const shuffled = { ...input, gaps: [...input.gaps].reverse(), summary: { ...input.summary, byEcosystem: [...input.summary.byEcosystem].reverse() } };
    expect(canonicalJson(coverageStatsFor(shuffled))).toBe(canonicalJson(coverageStatsFor(input)));
  });

  it('sanitizes basenames and keys', () => {
    expect(safeBasename(undefined)).toBeNull();
    expect(safeBasename('a/b/')).toBe('b');
    expect(safeBasename('..')).toBeNull();
    expect(safeBasename('dir/evil\nname.txt')).toBe('evilname.txt');
    expect(safeBasename(`x/${'a'.repeat(300)}`)).toHaveLength(100);
    expect(safeKey('PyPI')).toBe('pypi');
    expect(safeKey('pkg:github')).toBe('pkg:github');
    expect(safeKey('some free text, with acme-repo')).toBe('other');
  });
});
