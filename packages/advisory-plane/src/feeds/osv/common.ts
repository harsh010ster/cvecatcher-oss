/**
 * Helpers shared by the OSV and GHSA feeds (both owned by WP-04).
 * Pure functions only: identical input gives identical output.
 */
import type { Clock, Logger } from '@cvecatcher/contracts';

/**
 * Canonical advisory id. Preference order (contracts `Advisory.id`): CVE > GHSA > anything else (OSV id / vendor id).
 * Ties within a class are broken lexicographically so the choice is deterministic.
 */
export function canonicalId(ids: readonly string[]): { id: string; aliases: string[] } {
  const all = [...new Set(ids.map((s) => s.trim()).filter((s) => s.length > 0))].sort();
  if (all.length === 0) throw new Error('canonicalId: no ids');
  const rank = (s: string) => (/^CVE-/i.test(s) ? 0 : /^GHSA-/i.test(s) ? 1 : 2);
  let best = all[0]!;
  for (const s of all) if (rank(s) < rank(best)) best = s;
  return { id: best, aliases: all.filter((s) => s !== best) };
}

const TS_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(?:Z|\+00:00)$/;

/**
 * Turns an RFC 3339 UTC timestamp with any sub-second precision (OSV uses 0..9 digits) into a fixed-width
 * string that sorts correctly as text, e.g. "2026-11-28T01:30:04.830983176Z".
 */
export function timestampKey(ts: string): string {
  const m = TS_RE.exec(ts);
  if (m) return `${m[1]}.${(m[2] ?? '').padEnd(9, '0')}Z`;
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) throw new Error(`Invalid timestamp: ${JSON.stringify(ts)}`);
  return `${d.toISOString().slice(0, 19)}.${String(d.getUTCMilliseconds()).padStart(3, '0').padEnd(9, '0')}Z`;
}

export function compareTimestamps(a: string, b: string): number {
  const ka = timestampKey(a);
  const kb = timestampKey(b);
  return ka < kb ? -1 : ka > kb ? 1 : 0;
}

export const systemClock: Clock = { now: () => new Date() };

export const noopLogger: Logger = {
  debug() {},
  info() {},
  warn() {},
  error() {},
  child() {
    return noopLogger;
  },
};

export function headerValue(headers: Record<string, string>, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === lower) return v;
  return undefined;
}

/** Maps over items with bounded concurrency, preserving input order in the result. */
export async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  return out;
}

export function sortedUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort();
}
