/** ISO-8601 weeks (Monday start, UTC), "2026-W48". */

const DAY = 86_400_000;

export function isoWeek(at: string | Date): string {
  const d = new Date(at);
  const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const dow = t.getUTCDay() || 7;
  t.setUTCDate(t.getUTCDate() + 4 - dow);
  const year = t.getUTCFullYear();
  const week = Math.ceil(((t.getTime() - Date.UTC(year, 0, 1)) / DAY + 1) / 7);
  return `${year}-W${String(week).padStart(2, '0')}`;
}

/** Monday 00:00 UTC of the week containing `at`. */
export function weekStart(at: string | Date): Date {
  const d = new Date(at);
  const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const dow = t.getUTCDay() || 7;
  return new Date(t.getTime() - (dow - 1) * DAY);
}

/** The last `n` ISO weeks ending with the week of `now`, oldest first. */
export function lastWeeks(now: string, n: number): { week: string; start: string; end: string }[] {
  const cur = weekStart(now).getTime();
  const out: { week: string; start: string; end: string }[] = [];
  for (let i = n - 1; i >= 0; i--) {
    const s = new Date(cur - i * 7 * DAY);
    out.push({ week: isoWeek(s), start: s.toISOString(), end: new Date(s.getTime() + 7 * DAY).toISOString() });
  }
  return out;
}
