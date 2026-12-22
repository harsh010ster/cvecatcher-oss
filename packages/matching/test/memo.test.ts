import { describe, expect, it } from 'vitest';
import type { AffectedRange } from '@cvecatcher/contracts';
import { createSchemeRegistry, memoizeScheme, memoizeSchemeRegistry } from '../src/index.js';

describe('memoizeScheme (Wave 6 speed: dd-trace-java fix phase 43 min CPU-bound)', () => {
  const range: AffectedRange = { ecosystem: 'npm', packageName: 'x', ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }] }] };

  it('returns exactly what the inner scheme returns, evaluating each question once', () => {
    const inner = createSchemeRegistry().get('npm');
    let calls = 0;
    const counting = new Proxy(inner, { get: (t, p, r) => (p === 'isAffected' ? (v: string, a: AffectedRange) => (calls++, t.isAffected(v, a)) : Reflect.get(t, p, r)) });
    const m = memoizeScheme(counting);
    for (const v of ['0.9.0', '1.0.0', '1.1.5', '1.2.0', '2.0.0']) {
      expect(m.isAffected(v, range)).toBe(inner.isAffected(v, range));
      expect(m.isAffected(v, range)).toBe(inner.isAffected(v, range));
    }
    expect(calls).toBe(5);
    expect(m.compare('1.2.0', '1.10.0')).toBe(inner.compare('1.2.0', '1.10.0'));
    expect(m.isValid('not a version')).toBe(false);
    expect(memoizeScheme(m)).toBe(m);
  });

  it('forwards every other member (coerceBound, satisfies, key) and keeps errors uncached', () => {
    const reg = memoizeSchemeRegistry(createSchemeRegistry());
    const inner = createSchemeRegistry();
    expect(reg.list().map((s) => s.key)).toEqual(inner.list().map((s) => s.key));
    const npm = reg.get('npm') as { coerceBound?: unknown };
    expect(typeof npm.coerceBound).toBe(typeof (inner.get('npm') as { coerceBound?: unknown }).coerceBound);
    expect(reg.get('npm').satisfies('1.2.3', '^1.0.0')).toBe(true);
    expect(() => reg.get('npm').compare('x', 'y')).toThrow();
    expect(() => reg.get('npm').compare('x', 'y')).toThrow();
  });
});
