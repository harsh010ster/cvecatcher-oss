import type { Finding, FindingWithSuppression, Suppression, TenantContext, TriageStore } from '@cvecatcher/contracts';

/**
 * Anything that can answer "which of these findings are suppressed at `now`": the contract's TriageStore (fakes
 * included), optionally with PgTriageStore's suppressionsFor() fast path (one query, no finding re-reads).
 */
export type SuppressionReader = Pick<TriageStore, 'suppressions'> & {
  suppressionsFor?(ctx: TenantContext, findings: readonly Finding[], now: string): Promise<Map<string, Suppression>>;
};

/**
 * - `flag`: every finding is returned; suppressed ones carry `suppression` (the web app greys them out).
 * - `exclude`: suppressed findings are dropped (the actionable list, the digest).
 * - `only`: just the suppressed findings ("Suppressed" tab).
 */
export type SuppressionMode = 'flag' | 'exclude' | 'only';

/**
 * Overlays active suppressions on a page of findings, preserving order. Expired snoozes and accepted risks past their
 * review date are not active, so those findings reappear on their own. For the integrator to wire into
 * apps/api/src/routes/findings.ts (`?suppressed=flag|exclude|only`) and the weekly digest (`exclude`).
 *
 * Note for paginated lists: `exclude`/`only` filter after the page is read, so a page may hold fewer than `limit`
 * items while a next cursor exists; callers must keep paging on the cursor, not on the item count.
 */
export async function applySuppressions(
  reader: SuppressionReader,
  ctx: TenantContext,
  findings: readonly Finding[],
  now: string,
  mode: SuppressionMode = 'flag',
): Promise<FindingWithSuppression[]> {
  if (findings.length === 0) return [];
  const active = reader.suppressionsFor
    ? await reader.suppressionsFor(ctx, findings, now)
    : await reader.suppressions(ctx, findings.map((f) => f.id), now);
  const out: FindingWithSuppression[] = [];
  for (const f of findings) {
    const s = active.get(f.id);
    if (mode === 'exclude' && s) continue;
    if (mode === 'only' && !s) continue;
    out.push(s ? { ...f, suppression: s } : { ...f });
  }
  return out;
}

/** Convenience for the digest and alerting: the findings nobody has suppressed at `now`. */
export async function actionableFindings(reader: SuppressionReader, ctx: TenantContext, findings: readonly Finding[], now: string): Promise<Finding[]> {
  const kept = await applySuppressions(reader, ctx, findings, now, 'exclude');
  const ids = new Set(kept.map((f) => f.id));
  return findings.filter((f) => ids.has(f.id));
}
