import type { AffectedRange, RangeEvent } from '@cvecatcher/contracts';
import { InvalidVersionError } from '../errors.js';

/** The parts of a version scheme the OSV range evaluator needs. */
export interface OrderedScheme {
  readonly name: string;
  isValid(version: string): boolean;
  compare(a: string, b: string): number;
}

type Kind = 'introduced' | 'introduced_exclusive' | 'fixed' | 'last_affected' | 'limit';
interface Ev { kind: Kind; value: string; zero: boolean }

function toEv(e: RangeEvent): Ev {
  if ('introduced' in e) return { kind: 'introduced', value: e.introduced, zero: e.introduced === '0' };
  if ('introduced_exclusive' in e) return { kind: 'introduced_exclusive', value: e.introduced_exclusive, zero: false };
  if ('fixed' in e) return { kind: 'fixed', value: e.fixed, zero: false };
  if ('last_affected' in e) return { kind: 'last_affected', value: e.last_affected, zero: false };
  return { kind: 'limit', value: e.limit, zero: false };
}

const KIND_ORDER: Record<Kind, number> = { introduced: 0, fixed: 1, last_affected: 2, introduced_exclusive: 3, limit: 4 };

/**
 * OSV affected-range evaluation (https://ossf.github.io/osv-schema/#evaluation):
 *  - `versions` (explicit list) matches by scheme equality (falls back to string equality for entries the scheme cannot parse);
 *  - each non-GIT range: events are sorted by version ("introduced: 0" first) and replayed; the version is affected when the
 *    last applicable event is an `introduced` (`fixed` is exclusive, `last_affected` inclusive, and the cvecatcher
 *    extension `introduced_exclusive` opens the range strictly above its value);
 *  - `limit` events (if any) cap the range: the version must be below at least one limit ("*" = unbounded).
 * GIT ranges are ignored (commit hashes are not versions). Both SEMVER and ECOSYSTEM ranges are evaluated with the scheme's
 * own ordering. Throws InvalidVersionError if `version` or any range event (other than "0" / limit "*") is invalid, so the
 * caller can log and skip instead of silently mis-matching.
 */
export function isAffectedOsv(s: OrderedScheme, version: string, affected: AffectedRange): boolean {
  if (!s.isValid(version)) throw new InvalidVersionError(s.name, version);
  for (const v of affected.versions ?? []) {
    if (v === version) return true;
    if (s.isValid(v) && s.compare(v, version) === 0) return true;
  }
  for (const range of affected.ranges) {
    if (range.type === 'GIT') continue;
    const events = range.events.map(toEv);
    for (const e of events) {
      if (e.zero || (e.kind === 'limit' && e.value === '*')) continue;
      if (!s.isValid(e.value)) throw new InvalidVersionError(s.name, e.value);
    }
    const limits = events.filter((e) => e.kind === 'limit');
    if (limits.length > 0 && !limits.some((l) => l.value === '*' || s.compare(version, l.value) < 0)) continue;
    const ordered = events
      .filter((e) => e.kind !== 'limit')
      .sort((a, b) => {
        if (a.zero !== b.zero) return a.zero ? -1 : 1;
        const c = a.zero ? 0 : s.compare(a.value, b.value);
        return c !== 0 ? c : KIND_ORDER[a.kind] - KIND_ORDER[b.kind];
      });
    let affectedNow = false;
    for (const e of ordered) {
      if (e.kind === 'introduced') {
        if (e.zero || s.compare(version, e.value) >= 0) affectedNow = true;
      } else if (e.kind === 'introduced_exclusive') {
        if (s.compare(version, e.value) > 0) affectedNow = true;
      } else if (e.kind === 'fixed') {
        if (s.compare(version, e.value) >= 0) affectedNow = false;
      } else if (e.kind === 'last_affected') {
        if (s.compare(version, e.value) > 0) affectedNow = false;
      }
    }
    if (affectedNow) return true;
  }
  return false;
}
