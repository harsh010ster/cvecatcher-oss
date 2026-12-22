/**
 * WP-122: a browser link to a file, and optionally one line,
 * at a revision on the repository's Git host. Pure: no network, no credentials. Reports call it for the
 * manifest line of an action card.
 *
 * Line anchors as each host formats them:
 *   github        https://github.com/<owner>/<repo>/blob/<rev>/<path>#L23
 *   gitlab        <host>/<group>/<sub>/<repo>/-/blob/<rev>/<path>#L23
 *   bitbucket     https://bitbucket.org/<workspace>/<repo>/src/<rev>/<path>#lines-23
 *   azure-devops  https://dev.azure.com/<org>/<project>/_git/<repo>?path=/<path>&version=GC<sha>&line=23&lineEnd=24&lineStartColumn=1&lineEndColumn=1&lineStyle=plain&_a=contents
 *   gitea         <host>/<owner>/<repo>/src/commit/<sha>/<path>#L23   (src/branch/<name> for a branch)
 * `generic` (any Git URL) has no web view: undefined. Anything unsafe or malformed (a `..` path segment, a host that is
 * not http(s), a repo that does not have the provider's shape) is undefined too, never a guessed link.
 */
import type { GitProviderKey } from '@cvecatcher/contracts';

export interface SourceLinkInput {
  /** Absent = 'github' (contracts v0.8 Target.provider). */
  provider?: GitProviderKey;
  /** Base URL of a self-managed host (https://gitlab.example.com); absent = the provider's public cloud. */
  host?: string;
  /** "owner/name" (GitLab: "group/sub/name"; Azure DevOps: "org/project/name"). */
  repo: string;
  /** Commit SHA (preferred: the scanned revision) or branch name. Absent = the default branch where the host allows it. */
  revision?: string;
  /** File path relative to the repository root. */
  path: string;
  /** 1-based line. */
  line?: number;
}

const CLOUD: Partial<Record<GitProviderKey, string>> = {
  github: 'https://github.com',
  gitlab: 'https://gitlab.com',
  bitbucket: 'https://bitbucket.org',
  'azure-devops': 'https://dev.azure.com',
};
const SHA = /^[0-9a-f]{7,64}$/i;

const segments = (s: string): string[] | undefined => {
  const parts = s.replace(/^\.\/+/, '').split('/').filter((p) => p !== '' && p !== '.');
  if (!parts.length || parts.some((p) => p === '..' || /[\u0000-\u001f]/.test(p))) return undefined;
  return parts;
};
const enc = (parts: readonly string[]) => parts.map(encodeURIComponent).join('/');

function baseUrl(provider: GitProviderKey, host: string | undefined): string | undefined {
  const raw = host?.trim() || CLOUD[provider];
  if (!raw) return undefined;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return undefined;
  }
  if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.username || u.password || u.search || u.hash) return undefined;
  return `${u.origin}${u.pathname.replace(/\/+$/, '')}`;
}

/** Link to `path` (and `line`) at `revision` on the repository's host; undefined when no safe link can be formed. */
export function sourceLink(i: SourceLinkInput): string | undefined {
  const provider = i.provider ?? 'github';
  if (provider === 'generic') return undefined;
  const base = baseUrl(provider, i.host);
  const repo = segments(i.repo);
  const path = segments(i.path);
  if (!base || !repo || !path) return undefined;
  const line = i.line !== undefined && Number.isInteger(i.line) && i.line > 0 ? i.line : undefined;
  const rev = i.revision?.trim() || undefined;
  if (rev && (/[\s\u0000-\u001f]/.test(rev) || rev.split('/').includes('..'))) return undefined;
  const revPath = rev ? enc(rev.split('/')) : 'HEAD';
  switch (provider) {
    case 'github':
      if (repo.length !== 2) return undefined;
      return `${base}/${enc(repo)}/blob/${revPath}/${enc(path)}${line ? `#L${line}` : ''}`;
    case 'gitlab':
      if (repo.length < 2) return undefined;
      return `${base}/${enc(repo)}/-/blob/${revPath}/${enc(path)}${line ? `#L${line}` : ''}`;
    case 'bitbucket':
      if (repo.length !== 2) return undefined;
      return `${base}/${enc(repo)}/src/${revPath}/${enc(path)}${line ? `#lines-${line}` : ''}`;
    case 'gitea':
      if (repo.length !== 2 || !rev) return undefined;
      return `${base}/${enc(repo)}/src/${SHA.test(rev) ? 'commit' : 'branch'}/${revPath}/${enc(path)}${line ? `#L${line}` : ''}`;
    case 'azure-devops': {
      if (repo.length !== 3) return undefined;
      const [org, project, name] = repo as [string, string, string];
      const q = new URLSearchParams();
      q.set('path', `/${path.join('/')}`);
      if (rev) q.set('version', `${SHA.test(rev) && rev.length === 40 ? 'GC' : 'GB'}${rev}`);
      if (line) {
        q.set('line', String(line));
        q.set('lineEnd', String(line + 1));
        q.set('lineStartColumn', '1');
        q.set('lineEndColumn', '1');
        q.set('lineStyle', 'plain');
        q.set('_a', 'contents');
      }
      return `${base}/${encodeURIComponent(org)}/${encodeURIComponent(project)}/_git/${encodeURIComponent(name)}?${q.toString().replace(/%2F/g, '/')}`;
    }
    default:
      return undefined;
  }
}
