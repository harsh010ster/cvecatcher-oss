/** Normalises a driver timestamp (Date from pg/PGlite, or string) to ISO-8601 UTC. */
export function toIso(v: unknown): string {
  if (v instanceof Date) return v.toISOString();
  if (typeof v === 'string') return new Date(v).toISOString();
  throw new TypeError(`expected a timestamp, got ${typeof v}`);
}

/** Validates an ISO-8601 input and returns it normalised; throws on garbage so SQL never sees it. */
export function requireIso(v: string, field: string): string {
  const d = new Date(v);
  if (typeof v !== 'string' || Number.isNaN(d.getTime())) throw new RangeError(`${field} must be an ISO-8601 timestamp`);
  return d.toISOString();
}
