/**
 * GitHub `vulnerable_version_range` (e.g. "< 4.17.21", ">= 2.13.0, < 2.15.0", "<= 4.5.0", "= 1.2.3")
 * -> OSV-style range events. Pure.
 */
import type { RangeEvent, VersionRange } from '@cvecatcher/contracts';

export interface ConvertedRange {
  ranges: VersionRange[];
  /** Exact affected versions ("= x" constraints). */
  versions: string[];
}

const CONSTRAINT_RE = /^(>=|<=|>|<|=)?\s*(.+)$/;

/**
 * Converts a GitHub range into OSV events.
 * - no lower bound          -> introduced "0"
 * - ">= v" / "> v"          -> introduced v (">" cannot be expressed in OSV; we include v, erring on the safe side)
 * - "< v"                   -> fixed v
 * - "<= v"                  -> last_affected v
 * - "= v" (or a bare "v")   -> exact version, returned in `versions`
 * `firstPatched` is used as `fixed` only when the range has no upper bound at all.
 */
export function convertGhsaRange(range: string | null | undefined, type: VersionRange['type'], firstPatched?: string | null): ConvertedRange {
  const parts = (range ?? '')
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  let introduced: string | undefined;
  let upper: RangeEvent | undefined;
  const versions: string[] = [];
  for (const p of parts) {
    const m = CONSTRAINT_RE.exec(p);
    if (!m) continue;
    const op = m[1] ?? '=';
    const v = m[2]!.trim();
    if (op === '>=' || op === '>') introduced = v;
    else if (op === '<') upper = { fixed: v };
    else if (op === '<=') upper = { last_affected: v };
    else versions.push(v);
  }
  if (!upper && firstPatched) upper = { fixed: firstPatched };
  if (versions.length && !introduced && !upper) return { ranges: [], versions };
  const events: RangeEvent[] = [{ introduced: introduced ?? '0' }];
  if (upper) events.push(upper);
  return { ranges: [{ type, events }], versions };
}
