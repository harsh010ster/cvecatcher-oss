import type { HttpClient, Logger, VersionScheme } from '@cvecatcher/contracts';
import { isRecord } from './http.js';

/** Maximum size of the text returned by releaseNotes(), in UTF-8 bytes. */
export const RELEASE_NOTES_MAX_BYTES = 20 * 1024;
const TRUNCATION_MARKER = '\n\n[release notes truncated]\n';

export interface GitHubReleaseOptions {
  /** Default https://api.github.com (set for GitHub Enterprise or an air-gapped mirror). */
  apiBase?: string;
  /** Optional token for higher rate limits. Never logged. */
  token?: string;
  /** Max pages of 100 releases to scan (default 5). */
  maxPages?: number;
  timeoutMs?: number;
}

export interface GitHubRepo {
  owner: string;
  repo: string;
}

/**
 * Extract a GitHub owner/repo from repository metadata. Accepts the forms seen in npm `repository`
 * and PyPI `project_urls`: "github:o/r", "o/r" (npm shorthand), "git+https://github.com/o/r.git",
 * "git+ssh://git@github.com/o/r.git", "git@github.com:o/r.git", "https://github.com/o/r/tree/main/x".
 * Returns null for anything that is not a GitHub repository.
 */
export function parseGitHubRepo(raw: string | undefined | null, opts: { allowShorthand?: boolean } = {}): GitHubRepo | null {
  if (!raw) return null;
  const s = raw.trim();
  const clean = (owner: string, repo: string): GitHubRepo | null => {
    const r = repo.replace(/\.git$/i, '');
    if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(r) || r === '' || r === '.' || r === '..') return null;
    return { owner, repo: r };
  };
  let m = /^github:([^/\s]+)\/([^/#\s]+)/i.exec(s);
  if (m) return clean(m[1]!, m[2]!);
  m = /^(?:git\+)?(?:https?|ssh|git):\/\/(?:[^@/]+@)?(?:www\.)?github\.com[:/]([^/\s]+)\/([^/#?\s]+)/i.exec(s);
  if (m) return clean(m[1]!, m[2]!);
  m = /^git@github\.com:([^/\s]+)\/([^/#?\s]+)/i.exec(s);
  if (m) return clean(m[1]!, m[2]!);
  if (opts.allowShorthand) {
    m = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/.exec(s);
    if (m) return clean(m[1]!, m[2]!);
  }
  return null;
}

interface GhRelease {
  tag_name: string;
  name?: string | null;
  body?: string | null;
  draft?: boolean;
}

/**
 * Turn a release tag into a version. Handles "v1.2.3", "1.2.3", "pkg@1.2.3" (monorepos; skipped when the
 * prefix names another package), "release-1.2.3". Returns null when the scheme rejects every reading.
 */
export function tagToVersion(tag: string, packageName: string, scheme: VersionScheme): string | null {
  let t = tag.trim().replace(/^refs\/tags\//, '');
  const at = t.lastIndexOf('@');
  if (at > 0) {
    const prefix = t.slice(0, at);
    const base = packageName.split('/').pop() ?? packageName;
    if (prefix !== packageName && prefix !== base) return null;
    t = t.slice(at + 1);
  }
  const tries = [t, t.replace(/^v/i, ''), /(?:^|[^0-9A-Za-z])v?(\d[0-9A-Za-z.+!-]*)$/.exec(t)?.[1]];
  for (const c of tries) if (c && scheme.isValid(c)) return c;
  return null;
}

/** Truncate to at most `max` UTF-8 bytes, appending a marker, without splitting a code point. */
export function capUtf8(text: string, max = RELEASE_NOTES_MAX_BYTES): string {
  const enc = new TextEncoder();
  if (enc.encode(text).length <= max) return text;
  const budget = max - enc.encode(TRUNCATION_MARKER).length;
  let out = '';
  let used = 0;
  for (const ch of text) {
    const n = enc.encode(ch).length;
    if (used + n > budget) break;
    out += ch;
    used += n;
  }
  return out + TRUNCATION_MARKER;
}

/**
 * Release notes of GitHub releases with from < version <= to, oldest first, capped at 20 KB.
 * Returns "" when nothing is known (no repo, API error, no matching releases). Never throws on HTTP errors:
 * release notes are best-effort input for the release-risk classifier.
 */
export async function fetchGitHubReleaseNotes(
  http: HttpClient,
  scheme: VersionScheme,
  logger: Logger,
  args: { repo: GitHubRepo; packageName: string; from: string; to: string },
  opts: GitHubReleaseOptions = {},
): Promise<string> {
  const { repo, packageName, from, to } = args;
  if (!scheme.isValid(from) || !scheme.isValid(to) || scheme.compare(from, to) >= 0) return '';
  const apiBase = (opts.apiBase ?? 'https://api.github.com').replace(/\/+$/, '');
  const headers: Record<string, string> = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
  if (opts.token) headers.authorization = `Bearer ${opts.token}`;
  const maxPages = opts.maxPages ?? 5;
  const picked: { version: string; tag: string; text: string }[] = [];
  for (let page = 1; page <= maxPages; page++) {
    const url = `${apiBase}/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/releases?per_page=100&page=${page}`;
    let list: unknown;
    try {
      const res = await http.request({ method: 'GET', url, headers, timeoutMs: opts.timeoutMs ?? 30_000 });
      if (res.status !== 200) {
        logger.warn('github releases unavailable', { owner: repo.owner, repo: repo.repo, status: res.status });
        break;
      }
      list = JSON.parse(new TextDecoder().decode(res.body));
    } catch (e) {
      logger.warn('github releases request failed', { owner: repo.owner, repo: repo.repo, error: e instanceof Error ? e.name : 'unknown' });
      break;
    }
    if (!Array.isArray(list)) break;
    let olderThanFrom = 0;
    for (const r of list as unknown[]) {
      if (!isRecord(r) || typeof r.tag_name !== 'string') continue;
      const rel = r as unknown as GhRelease;
      if (rel.draft) continue;
      const v = tagToVersion(rel.tag_name, packageName, scheme);
      if (!v) continue;
      if (scheme.compare(v, from) <= 0) { olderThanFrom++; continue; }
      if (scheme.compare(v, to) > 0) continue;
      const title = rel.name && rel.name.trim() && rel.name.trim() !== rel.tag_name ? `${rel.tag_name} (${rel.name.trim()})` : rel.tag_name;
      picked.push({ version: v, tag: rel.tag_name, text: `## ${title}\n\n${(rel.body ?? '').replace(/\r\n/g, '\n').trim()}\n` });
    }
    // Releases are listed newest first; once a page is entirely older than `from` (or short), stop.
    if (list.length < 100 || olderThanFrom === list.length) break;
  }
  if (!picked.length) return '';
  const seen = new Set<string>();
  const ordered = picked
    .sort((a, b) => scheme.compare(a.version, b.version) || (a.tag < b.tag ? -1 : a.tag > b.tag ? 1 : 0))
    .filter((p) => (seen.has(p.tag) ? false : (seen.add(p.tag), true)));
  return capUtf8(ordered.map((p) => p.text).join('\n'));
}
