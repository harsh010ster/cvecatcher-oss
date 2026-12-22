import { isSafeRepoPath } from '../github/files.js';

/** Branch, tag or commit sha. No leading '-' (option injection), no whitespace/control chars, no '..'. Same as GitHub's. */
const REF_RE = /^(?!-)(?!.*\.\.)[A-Za-z0-9._/+@-]{1,255}$/;
export const SHA_RE = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
export const ZERO_SHA = /^0+$/;

export function assertRef(ref: string): void {
  if (typeof ref !== 'string' || !REF_RE.test(ref)) throw new Error('invalid git ref');
}

/**
 * A repo name of `segments` parts (min..max) separated by '/': GitHub/Gitea/Bitbucket "owner/name", GitLab nested
 * groups "group/sub/name", Azure DevOps "org/project/repo" (project names may contain spaces). Every segment is
 * URL-encoded by the caller; this rejects '.', '..', empty segments, backslashes and control characters.
 */
export function assertRepoName(repo: string, min = 2, max = 2): string[] {
  if (typeof repo !== 'string' || repo.length > 512) throw new Error('invalid repository name');
  const parts = repo.split('/');
  // eslint-disable-next-line no-control-regex
  const bad = parts.some((p) => p === '' || p === '.' || p === '..' || p.startsWith('-') || /[\\\x00-\x1f\x7f?#%]/.test(p) || p.trim() !== p);
  if (bad || parts.length < min || parts.length > max) throw new Error(`invalid repository name; expected ${min === max ? min : `${min}-${max}`} path segments`);
  return parts;
}

/** A repo-relative file path for readFile: rejects traversal ('..'), absolute paths, backslashes and `.git`. */
export function assertFilePath(path: string): string {
  const p = typeof path === 'string' ? path.replace(/^\/+/, '') : '';
  if (!isSafeRepoPath(p)) throw new Error('invalid repository file path');
  return p;
}

export const encodePath = (path: string) => path.split('/').map(encodeURIComponent).join('/');

export function assertPrNumber(n: number): void {
  if (!Number.isInteger(n) || n <= 0) throw new Error('invalid pull request number');
}

export const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export function once(fn: () => Promise<void>): () => Promise<void> {
  let p: Promise<void> | undefined;
  return () => (p ??= fn());
}
