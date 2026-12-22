/**
 * Every way a repository scan can stop has a stable cause code and one plain sentence. The sentence is what
 * scan_progress.reason stores (WP-128 column, at most 300 characters); the code is a pure function of the sentence
 * (`scanFailureCause`), so rows written before WP-141, and the sentences the detect workflow records itself, map to a
 * code without a schema change. The API returns both (GET /v1/scans); the web app shows the sentence and picks its
 * actions by code.
 *
 * Classification (`classifyScanError`) looks at error names and HTTP statuses only, never at raw messages that could
 * hold paths or repository content; only our own limit messages are passed through verbatim.
 */

/** Stable codes (API and web app). Add new ones at the end; never rename. */
export const SCAN_FAILURE_CAUSES = [
  'too_many_files',
  'took_too_long',
  'stopped_responding',
  'github_access_lost',
  'repo_not_found',
  'rate_limited',
  'internal',
] as const;
export type ScanFailureCause = (typeof SCAN_FAILURE_CAUSES)[number];

/** The sentence for causes whose text never varies. too_many_files and took_too_long carry numbers (see below). */
export const SCAN_FAILURE_SENTENCES: Readonly<Record<ScanFailureCause, string>> = Object.freeze({
  too_many_files: 'The dependency files of this repository are too large to fetch in one scan.',
  took_too_long: 'Fetching the files took too long.',
  stopped_responding: 'The scanner stopped responding (it may have run out of memory), so the scan was stopped. The next scheduled scan tries again.',
  github_access_lost: 'We can no longer read this repository on GitHub: the cvecatcher GitHub App was removed or no longer has access to it. Give the App access to this repository again, then retry.',
  repo_not_found: 'GitHub says this repository does not exist, or the cvecatcher GitHub App cannot see it. It may have been renamed, moved or deleted.',
  rate_limited: 'GitHub asked us to slow down (rate limit). The next scheduled scan tries again; you can also retry in an hour.',
  internal: 'The scan stopped before it finished. The next scheduled scan tries again.',
});

/** Causes a "retry now" cannot fix until the person changes something on GitHub (the web app says what). */
export const NEEDS_ACTION_CAUSES: ReadonlySet<ScanFailureCause> = new Set(['github_access_lost', 'repo_not_found']);

interface ErrorLike { name?: unknown; type?: unknown; message?: unknown; status?: unknown; cause?: unknown }

const nameOf = (e: ErrorLike): string => (typeof e.type === 'string' ? e.type : typeof e.name === 'string' ? e.name : '');

/** The cause and sentence for an error thrown while scanning (the activity side; Temporal failures are unwrapped). */
export function classifyScanError(err: unknown): { cause: ScanFailureCause; reason: string } {
  for (let e = err as ErrorLike | null | undefined, depth = 0; e && typeof e === 'object' && depth < 5; e = e.cause as ErrorLike | null | undefined, depth++) {
    const name = nameOf(e);
    const message = typeof e.message === 'string' ? e.message : '';
    const status = typeof e.status === 'number' ? e.status : null;
    if (name === 'ScanTooLargeError' && message) return { cause: 'too_many_files', reason: message };
    if (name === 'ScanStageTimeoutError' && message) return { cause: 'took_too_long', reason: message };
    if (name === 'TimeoutFailure') return { cause: 'stopped_responding', reason: SCAN_FAILURE_SENTENCES.stopped_responding };
    if (name === 'GitHubNotInstalledError' || name === 'GitConnectionMissingError' || name === 'GitCredentialError') return { cause: 'github_access_lost', reason: SCAN_FAILURE_SENTENCES.github_access_lost };
    if (name === 'GitHubRateLimitError') return { cause: 'rate_limited', reason: SCAN_FAILURE_SENTENCES.rate_limited };
    if ((name === 'GitHubApiError' || name === 'GitHostApiError') && status !== null) {
      if (status === 429) return { cause: 'rate_limited', reason: SCAN_FAILURE_SENTENCES.rate_limited };
      if (status === 401 || status === 403) return { cause: 'github_access_lost', reason: SCAN_FAILURE_SENTENCES.github_access_lost };
      if (status === 404) return { cause: 'repo_not_found', reason: SCAN_FAILURE_SENTENCES.repo_not_found };
    }
    // GitHubAppClient's size caps (our own messages; the repository name is not passed on).
    if (/exceed(s)? the (checkout size|per-file size) cap$/.test(message)) return { cause: 'too_many_files', reason: SCAN_FAILURE_SENTENCES.too_many_files };
  }
  return { cause: 'internal', reason: SCAN_FAILURE_SENTENCES.internal };
}

/** The code for a stored sentence. Pure; unknown sentences are `internal`. */
export function scanFailureCause(reason: string | null | undefined): ScanFailureCause {
  if (!reason) return 'internal';
  for (const c of SCAN_FAILURE_CAUSES) if (c !== 'internal' && SCAN_FAILURE_SENTENCES[c] === reason) return c;
  if (/^This repository is too large for one scan: /.test(reason)) return 'too_many_files';
  if (/took too long \(more than \d+ minutes?\)\.$/.test(reason)) return 'took_too_long';
  if (/^The scanner stopped responding/.test(reason)) return 'stopped_responding';
  return 'internal';
}

/** True for the catch-all sentence (the workflow records it when it cannot tell more). */
export function isGenericScanFailure(reason: string | null | undefined): boolean {
  return !reason || scanFailureCause(reason) === 'internal';
}
