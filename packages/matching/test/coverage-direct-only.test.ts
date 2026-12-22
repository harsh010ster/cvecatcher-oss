/**
 * Components from a requirements file that is not a complete lock were checked, but their dependencies were
 * never inventoried. Coverage counts them as direct-only and never claims 100% for them (healthchecks 4e7742e:
 * "checked 22 of 22 components (100%)" with only top-level pins).
 */
import { describe, expect, it } from 'vitest';
import type { Asset } from '@cvecatcher/contracts';
import { createSchemeRegistry } from '../src/index.js';
import { DIRECT_ONLY_SUFFIX, INCOMPLETE_LOCK_CONFIGURATION, assessCoverage, formatCoverage, isDirectOnlyAsset } from '../src/coverage.js';
// The reader's marker and coverage's must stay the same string (matching does not depend on ecosystems at runtime).
import { PYPI_INCOMPLETE_LOCK_CONFIGURATION } from '../../ecosystems/src/pypi/requirements.js';

const schemes = createSchemeRegistry();
const has = (e: Parameters<typeof schemes.has>[0]) => schemes.has(e);
const pypi = (name: string, manifestPath: string, directOnly: boolean, over: Partial<Asset> = {}): Asset => ({
  id: `${manifestPath}/${name}`, tenantId: 't', kind: 'package', ecosystem: 'pypi', name, version: '1.0.0', purl: `pkg:pypi/${name}@1.0.0`,
  location: { targetId: 'tg', manifestPath, direct: true, ...(directOnly ? { configuration: INCOMPLETE_LOCK_CONFIGURATION } : {}) },
  ...over,
});

describe('direct-only coverage (requirements files that are not a complete lock)', () => {
  it('uses the PyPI reader\'s marker', () => {
    expect(INCOMPLETE_LOCK_CONFIGURATION).toBe(PYPI_INCOMPLETE_LOCK_CONFIGURATION);
    expect(isDirectOnlyAsset(pypi('a', 'requirements.txt', true))).toBe(true);
    expect(isDirectOnlyAsset(pypi('a', 'uv.lock', false))).toBe(false);
  });

  it('all components direct-only: its own byEcosystem entry, and the coverage line never says 100%', () => {
    const comps = Array.from({ length: 22 }, (_, i) => pypi(`p${i}`, 'requirements.txt', true));
    const r = assessCoverage(comps, has);
    expect(r.summary).toEqual({ checked: 22, total: 22, byEcosystem: [{ key: `pypi${DIRECT_ONLY_SUFFIX}`, checked: 22, total: 22 }] });
    const line = formatCoverage(r.summary);
    expect(line).toBe('checked 22 of 22 components (22 without their dependencies: requirements files that are not a complete lock)');
    expect(line).not.toContain('100');
    expect(r.gaps).toEqual([]); // the named gap comes from the reader (one line per file), not from coverage
  });

  it('mixed with a complete lock: split entries, percentage plus the direct-only count', () => {
    const comps = [
      ...Array.from({ length: 3 }, (_, i) => pypi(`l${i}`, 'uv.lock', false)),
      pypi('d', 'requirements.txt', true),
      pypi('r', 'requirements.txt', true, { versionStatus: 'range' }),
      { ...pypi('x', 'x', false), ecosystem: undefined, purl: 'pkg:github/a/b@v1' } as Asset,
    ];
    const r = assessCoverage(comps, has);
    expect(r.summary.byEcosystem).toEqual([
      { key: 'pkg:github', checked: 0, total: 1 },
      // the range from the incomplete file was not checked at all: it stays under pypi with its own gap
      { key: 'pypi', checked: 3, total: 4 },
      { key: `pypi${DIRECT_ONLY_SUFFIX}`, checked: 1, total: 1 },
    ]);
    expect(r.summary).toMatchObject({ checked: 4, total: 6 });
    expect(r.gaps.map((g) => g.kind)).toEqual(['unsupported-ecosystem', 'unresolved-version']);
    expect(formatCoverage(r.summary)).toBe('checked 4 of 6 components (66.6%; 1 without their dependencies: requirements files that are not a complete lock)');
  });

  it('without direct-only components the line is unchanged', () => {
    const r = assessCoverage([pypi('a', 'uv.lock', false)], has);
    expect(formatCoverage(r.summary)).toBe('checked 1 of 1 components (100.0%)');
  });
});
