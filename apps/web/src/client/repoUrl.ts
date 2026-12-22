/**
 * The repository address a person pastes (or `/repos/add?url=`): https only, no credentials, github.com always, other public
 * hosts only while their host-* flag is on. The API checks again; this only gives a fast, plain answer.
 */
import type { FeatureFlagKey, FeatureFlags } from '../api/types.js';

/** Public Git hosts whose repositories can be added by link, and the flag that switches each on. GitHub is always on. */
export const HOST_FLAGS: Readonly<Record<string, FeatureFlagKey>> = {
  'gitlab.com': 'host-gitlab',
  'bitbucket.org': 'host-bitbucket',
  'dev.azure.com': 'host-azure-devops',
  'codeberg.org': 'host-gitea',
  'gitea.com': 'host-gitea',
};

export type CheckedRepoUrl =
  | { ok: true; url: string; host: string; /** "owner/repo" for display and matching. */ path: string }
  | { ok: false; error: string };

export function checkRepoUrl(input: string | null | undefined, flags: Partial<FeatureFlags>): CheckedRepoUrl {
  let raw = String(input ?? '').trim();
  if (!raw) return { ok: false, error: 'No repository address was given.' };
  if (raw.length > 2048) return { ok: false, error: 'That repository address is too long.' };
  if (/^git@|^ssh:\/\/|^git:\/\//i.test(raw)) return { ok: false, error: 'Only https:// addresses of public repositories can be added this way.' };
  if (/^http:\/\//i.test(raw)) return { ok: false, error: 'Only https:// addresses can be added.' };
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `https://${raw}`;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, error: 'That is not a valid repository address.' };
  }
  if (u.protocol !== 'https:') return { ok: false, error: 'Only https:// addresses can be added.' };
  if (u.username || u.password) return { ok: false, error: 'The address contains a user name or token; use the plain public address.' };
  const host = u.hostname.toLowerCase().replace(/^www\./, '');
  const segs = u.pathname.split('/').filter(Boolean);
  if (host !== 'github.com') {
    const flag = HOST_FLAGS[host];
    if (!flag || flags[flag] !== true) return { ok: false, error: 'Only public GitHub repositories can be added by link at the moment.' };
  }
  if (segs.length < 2) return { ok: false, error: 'The address needs the owner and the repository, e.g. https://github.com/owner/repo.' };
  if (host === 'github.com') {
    const owner = segs[0]!;
    const repo = segs[1]!.replace(/\.git$/, '');
    if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(owner) || !/^[A-Za-z0-9._-]{1,100}$/.test(repo)) {
      return { ok: false, error: 'That does not look like a GitHub repository address.' };
    }
    return { ok: true, url: `https://github.com/${owner}/${repo}`, host, path: `${owner}/${repo}` };
  }
  const path = u.pathname.replace(/^\/+|\/+$/g, '').replace(/\.git$/, '');
  return { ok: true, url: `https://${host}/${path}`, host, path };
}
