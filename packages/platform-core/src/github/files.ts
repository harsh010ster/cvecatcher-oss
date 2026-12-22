import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, resolve, sep } from 'node:path';

/** Default cap per fetched file. Larger files are skipped and reported (FileCheckoutSkip), never silently dropped. */
export const DEFAULT_MAX_FILE_BYTES = 20 * 1024 * 1024;
/** Default cap for all files of one checkout; exceeding it fails the checkout. */
export const DEFAULT_MAX_CHECKOUT_BYTES = 512 * 1024 * 1024;
/** Above this many matching files, checkoutFiles uses a blob-less partial clone instead of one API call per blob. */
/** WP-73 measured the partial clone cheaper in time, bytes and REST budget already at ~100 files (1.8 s vs 4.4 s). */
export const DEFAULT_MAX_API_FILES = 50;

/** A matching file checkoutFiles did not write, and why. Paths are repo-relative; callers turn them into coverage gaps. */
export interface FileCheckoutSkip {
  path: string;
  reason: 'too-large' | 'symlink' | 'unsafe-path';
}

/** Git tree entry modes. 120000 = symlink, 160000 = submodule (gitlink). */
export const SYMLINK_MODE = '120000';
const FILE_MODES = new Set(['100644', '100755', '100664']);

/**
 * A repo-relative path that is safe to write under a checkout directory: relative, no "." / ".." / empty segments,
 * no backslashes or control characters, and never inside a .git directory.
 */
export function isSafeRepoPath(path: string): boolean {
  if (!path || path.length > 4096 || path.startsWith('/') || path.includes('\\')) return false;
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(path)) return false;
  return path.split('/').every((seg) => seg !== '' && seg !== '.' && seg !== '..' && seg.toLowerCase() !== '.git');
}

/** Classifies a tree entry: write it, skip it (and say why), or ignore it (not a file / no match). */
export function classifyEntry(e: { path: string; mode: string; type: string }, match: (path: string) => boolean): 'write' | FileCheckoutSkip['reason'] | 'ignore' {
  if (e.type !== 'blob') return 'ignore'; // trees, submodules
  if (!match(e.path)) return 'ignore';
  if (!isSafeRepoPath(e.path)) return 'unsafe-path';
  if (e.mode === SYMLINK_MODE) return 'symlink';
  if (!FILE_MODES.has(e.mode)) return 'unsafe-path';
  return 'write';
}

/** Git's blob id of `content` (sha1 object format), to verify what the API returned. */
export function gitBlobSha1(content: Uint8Array): string {
  return createHash('sha1').update(`blob ${content.byteLength}\0`).update(content).digest('hex');
}

/** Writes `content` at `rel` under `root`, refusing anything that would land outside it. */
export async function writeRepoFile(root: string, rel: string, content: Uint8Array): Promise<void> {
  if (!isSafeRepoPath(rel)) throw new Error('refusing to write an unsafe repository path');
  const base = resolve(root);
  const full = resolve(base, rel);
  if (!full.startsWith(base + sep)) throw new Error('refusing to write outside the checkout');
  await mkdir(dirname(full), { recursive: true });
  // 'wx': never follow or overwrite something already there (a fresh directory only holds what we wrote).
  await writeFile(full, content, { flag: 'wx', mode: 0o644 });
}

/** Runs `fn` over `items` with at most `limit` in flight; results in input order. */
export async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  return out;
}

/** "a\0b\0" -> entries of `git ls-tree -r -z` ("<mode> <type> <sha>\t<path>"). */
export function parseLsTreeZ(stdout: string): { mode: string; type: string; sha: string; path: string }[] {
  const out: { mode: string; type: string; sha: string; path: string }[] = [];
  for (const rec of stdout.split('\0')) {
    if (!rec) continue;
    const tab = rec.indexOf('\t');
    if (tab < 0) continue;
    const [mode, type, sha] = rec.slice(0, tab).split(' ');
    if (!mode || !type || !sha || !/^[0-9a-f]{40,64}$/.test(sha)) continue;
    out.push({ mode, type, sha, path: rec.slice(tab + 1) });
  }
  return out;
}
