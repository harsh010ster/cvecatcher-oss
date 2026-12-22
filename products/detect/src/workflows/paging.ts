/**
 * Paged matching. The contract's `matchTarget` returns every candidate of a target in one activity result,
 * which reached ~800 KB on large repos (Temporal blob-size warnings; the hard limit is 2 MB).
 * detectWorkflow now asks for bounded pages instead. Type-only + constants: safe to import from workflow code.
 *
 * TODO(contract-change): move MatchPage / DetectPagingActivities into @cvecatcher/contracts/temporal
 * (DetectActivities.matchTargetPage) so apps/worker types it like the other activities. Until then it is an extra
 * activity of createDetectActivities, registered through the same object.
 */
import type { MatchCandidate, TenantId } from '@cvecatcher/contracts';

/** Keyset position: the key of the last candidate already returned (see matchKey). */
export type MatchPageCursor = string;

export interface MatchPageRequest {
  /** null = first page. */
  after: MatchPageCursor | null;
  /** Candidates per page (clamped to 1..MAX_MATCH_PAGE_SIZE). */
  size: number;
}

export interface MatchPage {
  /** At most `size` candidates, one per (advisory, asset), ordered by matchKey. */
  candidates: MatchCandidate[];
  /** Pass as `after` for the next page; null when this was the last one. */
  next: MatchPageCursor | null;
  /** Candidates of the whole match (all pages). */
  total: number;
}

export interface DetectPagingActivities {
  matchTargetPage(tenantId: TenantId, targetId: string, advisoryIds: string[] | 'all', page: MatchPageRequest): Promise<MatchPage>;
}

/**
 * Candidates per page. A candidate carries one Asset (~0.5-1 KB serialized with purl and location), so 100 keeps a
 * page around 100 KB, far below Temporal's 2 MB blob limit and its 512 KB warning.
 */
export const DEFAULT_MATCH_PAGE_SIZE = 100;
export const MAX_MATCH_PAGE_SIZE = 500;

/** patched() id gating the paged path, so histories recorded before WP-41 still replay. */
export const PAGED_MATCH_PATCH = 'wp41-paged-match';

/** Total order of candidates within a match, and the keyset cursor. */
export function matchKey(c: Pick<MatchCandidate, 'advisoryId'> & { asset: { id: string } }): string {
  return `${c.advisoryId}\u0000${c.asset.id}`;
}
