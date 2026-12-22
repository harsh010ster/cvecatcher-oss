/**
 * Links from a card to the manifest line on the Git host, at the scanned revision.
 *
 * TODO(WP-122): use `sourceLink` from platform-core/src/git/links.ts once it lands (GitLab, Bitbucket, Azure DevOps,
 * Gitea and self-managed hosts). Until then this local fallback covers GitHub only and returns null elsewhere, so the
 * card shows the path without a link rather than a wrong one.
 */
import type { GitProviderKey } from '../../api/types.js';

export interface SourceRepo {
  provider: GitProviderKey;
  host: string | null;
  ref: string;
  defaultBranch: string | null;
}

const SEGMENT = /^[A-Za-z0-9._-]+$/;

export function sourceLink(repo: SourceRepo | undefined, path: string, line?: number, revision?: string | null): string | null {
  if (!repo || repo.provider !== 'github' || (repo.host && repo.host !== 'https://github.com')) return null;
  const parts = repo.ref.split('/');
  if (parts.length !== 2 || !parts.every((p) => SEGMENT.test(p))) return null;
  const clean = path.replace(/^\/+/, '');
  if (!clean || clean.split('/').some((s) => s === '..' || s === '')) return null;
  const rev = revision && /^[A-Za-z0-9._/-]{1,200}$/.test(revision) ? revision : (repo.defaultBranch ?? 'HEAD');
  const file = clean.split('/').map(encodeURIComponent).join('/');
  return `https://github.com/${parts[0]}/${parts[1]}/blob/${rev.split('/').map(encodeURIComponent).join('/')}/${file}${line ? `#L${line}` : ''}`;
}

/** The advisory's public page (GitHub advisories for GHSA ids, NVD for CVE ids, OSV for the rest). */
export function advisoryLink(id: string): string {
  if (/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/.test(id)) return `https://github.com/advisories/${id}`;
  if (/^CVE-\d{4}-\d{4,}$/.test(id)) return `https://nvd.nist.gov/vuln/detail/${id}`;
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
}
