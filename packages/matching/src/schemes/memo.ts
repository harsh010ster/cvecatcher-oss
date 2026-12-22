// Wave 6 speed: dd-trace-java's fix phase took 43 min CPU-bound (D8). Upgrade selection evaluates every candidate
// version of a package against every advisory of that package, once per (package, version, advisory) finding, so the
// same `isAffected(version, range)` was recomputed ~60x for packages like netty. A memoizing wrapper keeps the answers.
// Pure: the wrapped scheme returns exactly what the inner scheme returns (errors included, they are not cached).
import type { AffectedRange, Ecosystem, VersionScheme } from '@cvecatcher/contracts';
import { FactoryRegistry } from '@cvecatcher/contracts';
import type { SchemeRegistry } from './registry.js';

/** Bound on the compare/isValid caches per scheme, so a huge scan cannot grow them without limit. */
const MAX_ENTRIES = 500_000;

const MEMO = Symbol('cvecatcher.memoizedScheme');

/**
 * A scheme that caches isAffected (per range object), compare and isValid. Same answers as `scheme`; every other
 * member (coerceBound, name, ...) is forwarded untouched, so callers that probe optional methods see no difference.
 */
export function memoizeScheme<S extends VersionScheme>(scheme: S): S {
  if ((scheme as unknown as Record<symbol, unknown>)[MEMO]) return scheme;
  const affected = new WeakMap<AffectedRange, Map<string, boolean>>();
  const cmp = new Map<string, number>();
  const valid = new Map<string, boolean>();
  const isValid = (version: string): boolean => {
    let v = valid.get(version);
    if (v === undefined) {
      v = scheme.isValid(version);
      if (valid.size >= MAX_ENTRIES) valid.clear();
      valid.set(version, v);
    }
    return v;
  };
  const compare = (a: string, b: string): number => {
    const k = `${a}\u0000${b}`;
    let r = cmp.get(k);
    if (r === undefined) {
      r = scheme.compare(a, b);
      if (cmp.size >= MAX_ENTRIES) cmp.clear();
      cmp.set(k, r);
    }
    return r;
  };
  const isAffected = (version: string, range: AffectedRange): boolean => {
    let byVersion = affected.get(range);
    if (!byVersion) affected.set(range, (byVersion = new Map()));
    let r = byVersion.get(version);
    if (r === undefined) {
      r = scheme.isAffected(version, range);
      byVersion.set(version, r);
    }
    return r;
  };
  return new Proxy(scheme, {
    get(target, prop, receiver) {
      if (prop === MEMO) return true;
      if (prop === 'isValid') return isValid;
      if (prop === 'compare') return compare;
      if (prop === 'isAffected') return isAffected;
      const v = Reflect.get(target, prop, receiver) as unknown;
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v;
    },
  });
}

/** A registry whose schemes are memoized (one cache per scheme, shared by every caller of the registry). */
export function memoizeSchemeRegistry(reg: SchemeRegistry): SchemeRegistry {
  const out: SchemeRegistry = new FactoryRegistry('VersionScheme');
  for (const s of reg.list()) out.register(memoizeScheme(s));
  return out;
}
