/**
 * WP-71 coverage-gap telemetry: the content-free statistics detect keeps per scan, and the pure function that
 * derives them from the typed CoverageSummary / CoverageGap (contracts v0.5).
 *
 * What is kept: component counts per ecosystem key, and gap counts by (kind, ecosystem key, file basename).
 * What is never kept: paths beyond the basename, package names, versions, repo names, gap detail text.
 */
import type { CoverageGap, CoverageSummary, TenantContext } from '@cvecatcher/contracts';

// TODO(contract-change): CoverageScanStats, CoverageGapStat, CoverageTrendPoint, PlatformGapStat and
// CoverageStatsStore belong in @cvecatcher/contracts (domain.ts / interfaces.ts) so apps/api and the dashboard can
// type against them. Local until then; see the WP-71 PR, "Contract-change requests".

export type CoverageGapKind = CoverageGap['kind'];

/** One gap bucket of a scan. `ecosystem`: Ecosystem, "pkg:<purl type>" or null; `basename`: file name or null. */
export interface CoverageGapStat {
  kind: CoverageGapKind;
  ecosystem: string | null;
  basename: string | null;
  /** CoverageGap entries in this bucket. */
  entries: number;
  /** Sum of their `count` (components or entries affected). */
  components: number;
}

/** Coverage of one scan (one SBOM) of one target. */
export interface CoverageScanStats {
  targetId: string;
  /** The SBOM id. */
  scanId: string;
  /** ISO time the scan was first recorded. */
  recordedAt: string;
  total: number;
  checked: number;
  byEcosystem: { key: string; total: number; checked: number }[];
  gaps: CoverageGapStat[];
}

/** One point of a target's trend (oldest first). */
export interface CoverageTrendPoint {
  targetId: string;
  scanId: string;
  recordedAt: string;
  total: number;
  checked: number;
  /** Sum of gap entries in that scan. */
  gapEntries: number;
}

/** Cross-tenant gap bucket (platform admin). Never carries tenant, target or scan ids. */
export interface PlatformGapStat {
  kind: CoverageGapKind;
  ecosystem: string | null;
  /** File basename; '*' = basenames seen in fewer tenants than the privacy threshold; null = no file. */
  basename: string | null;
  /** Tenants whose latest scan of some target has this gap. */
  tenants: number;
  /** Targets (across tenants) whose latest scan has this gap. */
  targets: number;
  entries: number;
  components: number;
}

export interface CoverageQuery {
  /** Only this target. */
  targetId?: string;
}

/** Where detect keeps coverage statistics (PgCoverageStatsStore, InMemoryCoverageStatsStore). */
export interface CoverageStatsStore {
  /** Idempotent per (target, scan): re-recording replaces the counts and keeps the first recordedAt. */
  record(ctx: TenantContext, stats: CoverageScanStats): Promise<void>;
  /** Latest scan per target, sorted by targetId. */
  current(ctx: TenantContext, q?: CoverageQuery): Promise<CoverageScanStats[]>;
  /** Last `limit` (default 30) scans per target, sorted by targetId then oldest first. */
  trend(ctx: TenantContext, q?: CoverageQuery & { limit?: number }): Promise<CoverageTrendPoint[]>;
  /**
   * Platform-wide gap buckets over every target's latest scan, across tenants (no tenant ids).
   * Basenames seen in fewer than `minTenants` (default 2) tenants are collapsed into '*'.
   * Sorted by tenants desc, components desc, then kind, ecosystem, basename.
   */
  platformGaps(opts?: { minTenants?: number }): Promise<PlatformGapStat[]>;
}

export const DEFAULT_TREND_LIMIT = 30;
export const MAX_TREND_LIMIT = 200;
export const DEFAULT_MIN_TENANTS = 2;

const MAX_BASENAME = 100;
const KEY_RE = /^[a-z0-9][a-z0-9:._+-]{0,63}$/;

/** Last path segment, without control characters, at most 100 chars; null when nothing is left. */
export function safeBasename(path: string | undefined): string | null {
  if (!path) return null;
  const last = path.split(/[/\\]/).filter(Boolean).pop() ?? '';
  // eslint-disable-next-line no-control-regex
  const clean = last.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (!clean || clean === '.' || clean === '..') return null;
  return clean.length > MAX_BASENAME ? clean.slice(0, MAX_BASENAME) : clean;
}

/** Ecosystem keys are short lowercase identifiers; anything else becomes "other" (never free text). */
export function safeKey(key: string | undefined): string | null {
  if (!key) return null;
  const k = key.toLowerCase();
  return KEY_RE.test(k) ? k : 'other';
}

function gapEcosystem(g: CoverageGap): string | null {
  if (g.ecosystem) return safeKey(g.ecosystem);
  if (g.purlType) return safeKey(`pkg:${g.purlType}`);
  return null;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const nz = (n: number) => (Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0);

/**
 * Content-free statistics of one scan. Pure and deterministic: identical input gives identical (sorted) output.
 * Gap `detail` and full `path` are dropped; only the basename of `path` survives.
 */
export function coverageStatsFor(input: {
  targetId: string;
  scanId: string;
  recordedAt: string;
  summary: CoverageSummary;
  gaps: readonly CoverageGap[];
}): CoverageScanStats {
  const eco = new Map<string, { total: number; checked: number }>();
  for (const e of input.summary.byEcosystem) {
    const k = safeKey(e.key) ?? 'other';
    const s = eco.get(k) ?? { total: 0, checked: 0 };
    s.total += nz(e.total);
    s.checked += nz(e.checked);
    eco.set(k, s);
  }
  const buckets = new Map<string, CoverageGapStat>();
  for (const g of input.gaps) {
    const ecosystem = gapEcosystem(g);
    const basename = safeBasename(g.path);
    const k = JSON.stringify([g.kind, ecosystem ?? '', basename ?? '']);
    const b = buckets.get(k) ?? { kind: g.kind, ecosystem, basename, entries: 0, components: 0 };
    b.entries += 1;
    b.components += Math.max(1, nz(g.count));
    buckets.set(k, b);
  }
  return {
    targetId: input.targetId,
    scanId: input.scanId,
    recordedAt: input.recordedAt,
    total: nz(input.summary.total),
    checked: nz(input.summary.checked),
    byEcosystem: [...eco.entries()].sort(([a], [b]) => cmp(a, b)).map(([key, s]) => ({ key, ...s })),
    gaps: [...buckets.entries()].sort(([a], [b]) => cmp(a, b)).map(([, b]) => b),
  };
}
