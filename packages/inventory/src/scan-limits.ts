/**
 * A scan never hangs. Each stage has a time budget scaled by repository size, the hosted scan has a package
 * limit, and both fail with a plain, non-retryable reason instead of being retried for hours.
 *
 * Package limit: the plan's WorkspaceLimits.packagesPerScan (contracts v0.11, billing catalog), read per workspace by the
 * hosted worker only (self-hosted and the CLI have no limit). MAX_PACKAGES_PER_SCAN (50,000, the Team and Business value)
 * is the worker's fallback when the plan cannot be read. Sized from the
 * measured bench (apps/worker/test/big-repo-bench.test.ts): 45,050 packages from 922 dependency files through the
 * worker's composition took 18 s with a peak heap of 335 MB and peak RSS of 832 MB (whole test process, PGlite
 * included), well under the worker's 1536 MB heap / 2560 MB container (deploy/prod/docker-compose.yml). So 50,000
 * leaves room for the owner's repository even with fixtures included, and protects matching and storage.
 *
 * Budgets (ms; `scale` multiplies all of them, e.g. FUZZ_BUDGET_SCALE in tests):
 *   fetch      10 min flat: the tree listing that would size it is part of the fetch.
 *   inventory  2 min + 250 ms per dependency file, at most 30 min.
 *   match      5 min + 20 ms per package, at most 45 min.
 */

export const MAX_PACKAGES_PER_SCAN = 50_000;

export type ScanStage = 'fetch' | 'inventory' | 'match';

export interface ScanBudget {
  fetchMs: number;
  inventoryMs: number;
  matchMs: number;
}

const MIN = 60_000;

export function scanBudget(size: { dependencyFiles?: number; packages?: number } = {}, scale = 1): ScanBudget {
  const files = Math.max(0, size.dependencyFiles ?? 0);
  const pkgs = Math.max(0, size.packages ?? 0);
  return {
    fetchMs: Math.round(10 * MIN * scale),
    inventoryMs: Math.round(Math.min(30 * MIN, 2 * MIN + 250 * files) * scale),
    matchMs: Math.round(Math.min(45 * MIN, 5 * MIN + 20 * pkgs) * scale),
  };
}

const fmt = (n: number) => n.toLocaleString('en-US');
const minutes = (ms: number) => {
  const m = Math.max(1, Math.round(ms / MIN));
  return `${m} ${m === 1 ? 'minute' : 'minutes'}`;
};

/** Too many packages for one scan. Non-retryable: the same repository will be just as large on the next attempt. */
export class ScanTooLargeError extends Error {
  constructor(readonly packages: number, readonly limit: number) {
    super(`This repository is too large for one scan: ${fmt(packages)} packages; the limit is ${fmt(limit)}.`);
    this.name = 'ScanTooLargeError';
  }
}

const STAGE_TEXT: Record<ScanStage, string> = {
  fetch: 'Fetching the files took too long',
  inventory: 'Reading the dependency files took too long',
  match: 'Matching the packages against advisories took too long',
};

/** A stage ran over its budget. Non-retryable: the workflow fails with this message instead of retrying forever. */
export class ScanStageTimeoutError extends Error {
  constructor(readonly stage: ScanStage, readonly budgetMs: number) {
    super(`${STAGE_TEXT[stage]} (more than ${minutes(budgetMs)}).`);
    this.name = 'ScanStageTimeoutError';
  }
}

/** Error names the workflows must not retry (activity retry policies add them to NON_RETRYABLE). */
export const SCAN_LIMIT_ERRORS = ['ScanTooLargeError', 'ScanStageTimeoutError'] as const;

/**
 * Resolves with `work` or rejects with ScanStageTimeoutError after `budgetMs`. JavaScript cannot cancel the work: a
 * result that arrives late is handed to `late` (e.g. to remove a checkout directory), and the activity has already
 * failed, so the worker moves on.
 */
export async function withStageBudget<T>(stage: ScanStage, budgetMs: number, work: Promise<T>, late?: (value: T) => unknown): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      reject(new ScanStageTimeoutError(stage, budgetMs));
    }, budgetMs);
    (timer as { unref?: () => void }).unref?.();
  });
  try {
    return await Promise.race([work, deadline]);
  } finally {
    clearTimeout(timer);
    if (timedOut) {
      work.then((v) => late?.(v), () => undefined).catch(() => undefined);
    }
  }
}

/** Throws ScanTooLargeError when `packages` is over `limit`. */
export function assertPackageLimit(packages: number, limit = MAX_PACKAGES_PER_SCAN): void {
  if (packages > limit) throw new ScanTooLargeError(packages, limit);
}

/** The plain reason for a scan failure, for the user. Unknown errors get a generic line (never the raw message). */
export function scanFailureReason(err: unknown): string {
  const e = err as { name?: unknown; message?: unknown; cause?: unknown; failure?: unknown } | null;
  const name = typeof e?.name === 'string' ? e.name : '';
  const message = typeof e?.message === 'string' ? e.message : '';
  if (name === 'ScanTooLargeError' || name === 'ScanStageTimeoutError') return message;
  // Temporal wraps activity errors: ActivityFailure { cause: ApplicationFailure { type, message } }, TimeoutFailure.
  const cause = (e?.cause ?? null) as { name?: unknown; type?: unknown; message?: unknown; timeoutType?: unknown } | null;
  if (cause) {
    const type = typeof cause.type === 'string' ? cause.type : typeof cause.name === 'string' ? cause.name : '';
    if ((type === 'ScanTooLargeError' || type === 'ScanStageTimeoutError') && typeof cause.message === 'string') return cause.message;
    if (cause.name === 'TimeoutFailure' || type === 'TimeoutFailure') {
      return 'The scanner stopped responding (it may have run out of memory), so the scan was stopped. The next scheduled scan tries again.';
    }
  }
  return 'The scan stopped before it finished. The next scheduled scan tries again.';
}
