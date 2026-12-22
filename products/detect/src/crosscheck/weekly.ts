/**
 * Weekly aggregate: recall vs Dependabot per ecosystem across opted-in workspaces and the top 20 miss clusters,
 * (`minWorkspaces` >= 3, no workspace or repo identifiers, items with a stable key,
 * title, evidence and action).
 */
import { recallVsDependabot } from './compare.js';
import type { CrosscheckStore, EcosystemRecallCell, MissClusterCell } from './store.js';

/** Same floor as @cvecatcher/telemetry's MIN_WORKSPACES_PER_CELL: can be raised, never lowered. */
export const CROSSCHECK_MIN_WORKSPACES = 3;
export const CROSSCHECK_TOP_MISSES = 20;

export interface CrosscheckLearningItem {
  key: string;
  title: string;
  evidence: string;
  action: string;
}

export interface CrosscheckWeeklyReport {
  kind: 'dependabot-crosscheck';
  since: string;
  until: string;
  minWorkspaces: number;
  recallByEcosystem: (EcosystemRecallCell & { recall: number | null })[];
  topMissClusters: MissClusterCell[];
  learningItems: CrosscheckLearningItem[];
}

export async function crosscheckWeeklyReport(
  store: CrosscheckStore,
  opts: { until: string; days?: number; minWorkspaces?: number; top?: number },
): Promise<CrosscheckWeeklyReport> {
  const minWorkspaces = Math.max(CROSSCHECK_MIN_WORKSPACES, Math.trunc(opts.minWorkspaces ?? CROSSCHECK_MIN_WORKSPACES));
  const until = new Date(opts.until);
  const since = new Date(until.getTime() - (opts.days ?? 7) * 86_400_000);
  const w = { since: since.toISOString(), until: until.toISOString(), minWorkspaces };
  const recall = (await store.recallByEcosystem(w)).map((c) => ({ ...c, recall: recallVsDependabot(c) }));
  const misses = await store.missClusters({ ...w, limit: opts.top ?? CROSSCHECK_TOP_MISSES });
  return { kind: 'dependabot-crosscheck', ...w, recallByEcosystem: recall, topMissClusters: misses, learningItems: learningItemsOf(misses) };
}

/** Each miss cluster as a learning item; triage (cause class) happens offline. */
export function learningItemsOf(misses: readonly MissClusterCell[]): CrosscheckLearningItem[] {
  return misses.map((m) => ({
    key: `dependabot-miss:${m.ecosystem}:${m.package}:${m.advisoryId}:${m.basename}`,
    title: `Dependabot reports ${m.advisoryId} on ${m.package} (${m.ecosystem}) and we do not`,
    evidence: `${m.workspaces} workspaces, ${m.targets} repos, ${m.rows} rows; manifest ${m.basename || '(none)'}.`,
    action: `Reproduce with a minimal ${m.basename || 'manifest'}; classify: advisory-missing, `
      + `file-not-read / package-missing / version-differs (WP-134 inventory) or not-matched (matcher).`,
  }));
}
