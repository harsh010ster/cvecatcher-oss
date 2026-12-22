import type { Advisory, Asset, Priority, PriorityFactors, PriorityTier, Scorer, Target } from '@cvecatcher/contracts';

/**
 * Score weights (0..100). See README "Scoring". Every term is non-decreasing in its factor, and floors are applied with
 * max(), so the score is monotonic in CVSS, EPSS, KEV, internet exposure, environment, directness and malicious.
 */
export const SCORE_WEIGHTS = {
  /** points per CVSS point (0..10 -> 0..50) */
  cvssPerPoint: 5,
  /** CVSS assumed when no score is known (a mid "medium") */
  cvssUnknown: 5,
  /** EPSS probability 0..1 -> 0..20 */
  epssMax: 20,
  kev: 20,
  internetFacing: 8,
  environment: { prod: 7, staging: 3, dev: 0 },
  direct: 5,
  malicious: 40,
  /**
   * Subtracted for dev/test-only packages (they never ship), unless the advisory is in KEV or the package is malicious:
   * install-time malware runs on developer and CI machines, so it keeps full priority.
   */
  devOnlyPenalty: 10,
} as const;

export const TIER_THRESHOLDS = { critical: 80, high: 60, medium: 35 } as const;

/** Score floors: a KEV finding is always at least "high", a malicious package always "critical". */
export const SCORE_FLOORS = { kev: TIER_THRESHOLDS.high, malicious: TIER_THRESHOLDS.critical } as const;

function finite(x: number | undefined, lo: number, hi: number): number | undefined {
  if (x === undefined || !Number.isFinite(x)) return undefined;
  return Math.min(hi, Math.max(lo, x));
}

export function tierFor(score: number): PriorityTier {
  if (score >= TIER_THRESHOLDS.critical) return 'critical';
  if (score >= TIER_THRESHOLDS.high) return 'high';
  if (score >= TIER_THRESHOLDS.medium) return 'medium';
  return 'low';
}

export class DefaultScorer implements Scorer {
  score(factors: PriorityFactors): Priority {
    const w = SCORE_WEIGHTS;
    const cvss = finite(factors.cvss, 0, 10) ?? w.cvssUnknown;
    const epss = finite(factors.epss, 0, 1) ?? 0;
    // integer arithmetic in hundredths to avoid float drift: cvss has 1 decimal, epss up to 5 decimals in practice
    let s = Math.round(cvss * w.cvssPerPoint * 100) + Math.round(epss * w.epssMax * 100);
    if (factors.kev) s += w.kev * 100;
    if (factors.internetFacing) s += w.internetFacing * 100;
    s += (w.environment[factors.environment] ?? 0) * 100;
    if (factors.direct) s += w.direct * 100;
    if (factors.malicious) s += w.malicious * 100;
    if (factors.devOnly && !factors.kev && !factors.malicious) s -= w.devOnlyPenalty * 100;
    let score = Math.min(100, Math.max(0, Math.round(s / 100)));
    if (factors.kev) score = Math.max(score, SCORE_FLOORS.kev);
    if (factors.malicious) score = Math.max(score, SCORE_FLOORS.malicious);
    return { score, tier: tierFor(score), factors: { ...factors } };
  }
}

/**
 * Builds PriorityFactors for a finding candidate. CVSS = the highest base score across the advisory's CVSS entries
 * (v3.1 and v4.0 are both 0..10); EPSS = probability. Pure.
 */
export function priorityFactors(advisory: Advisory, asset: Asset, target: Pick<Target, 'internetFacing' | 'environment'>): PriorityFactors {
  const scores = advisory.cvss.map((c) => c.score).filter((x): x is number => typeof x === 'number' && Number.isFinite(x));
  const f: PriorityFactors = {
    kev: advisory.kev !== undefined,
    internetFacing: target.internetFacing,
    environment: target.environment,
    direct: asset.location.direct,
    malicious: advisory.malicious === true,
  };
  if (asset.location.scope === 'development') f.devOnly = true;
  if (scores.length) f.cvss = Math.max(...scores);
  if (advisory.epss && Number.isFinite(advisory.epss.score)) f.epss = advisory.epss.score;
  return f;
}
