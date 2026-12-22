/**
 * contracts v0.13 (pricing 2026-12-02): keeps `Target.private` in step with the Git host, so private and public
 * repositories count against their own plan limits. Run by the hosted worker before each scheduled rescan (a repo
 * made public or private since is re-counted) and usable once for rows whose visibility is unknown.
 *
 * Connection repos: one `listRepos` per connection; the host's answer wins. Generic targets: a clone URL without a
 * deploy key is public, a deploy key or an upload is private (what the add routes write). A repo the host no longer
 * lists, or a connection that fails, keeps its stored value; unknown stays unknown and counts as private.
 */
import type { GitConnectionStore, GitHostRegistry, Logger, RemoteRepo, Target, TargetRepository, TenantContext } from '@cvecatcher/contracts';

export interface RepoVisibilityDeps {
  targets: Pick<TargetRepository, 'list' | 'upsert'>;
  connections: Pick<GitConnectionStore, 'get'>;
  hosts: Pick<GitHostRegistry, 'forProvider'>;
  logger?: Logger;
}

export interface RepoVisibilityResult {
  checked: number;
  changed: number;
  /** Repo targets whose visibility is still unknown (counted as private). */
  unknown: number;
  /** Connections whose repository list could not be read. */
  failed: number;
}

/** What the stored row says about a generic (URL or upload) target. */
export function genericVisibility(t: Pick<Target, 'host' | 'connectionId'>): boolean {
  return !t.host || !!t.connectionId;
}

export async function syncRepoVisibility(d: RepoVisibilityDeps, ctx: TenantContext, opts: { onlyUnknown?: boolean } = {}): Promise<RepoVisibilityResult> {
  const out: RepoVisibilityResult = { checked: 0, changed: 0, unknown: 0, failed: 0 };
  const repos = (await d.targets.list(ctx)).filter((t) => t.tenantId === ctx.tenantId && t.kind === 'repo' && (!opts.onlyUnknown || t.private === undefined));
  const byConn = new Map<string, Target[]>();
  const updates: Target[] = [];
  for (const t of repos) {
    const provider = t.provider ?? 'github';
    if (provider === 'generic') {
      const p = genericVisibility(t);
      if (t.private !== p) updates.push({ ...t, private: p });
      continue;
    }
    if (!t.connectionId) {
      if (t.private === undefined) out.unknown++;
      continue;
    }
    byConn.set(t.connectionId, [...(byConn.get(t.connectionId) ?? []), t]);
  }
  for (const [connectionId, list] of [...byConn.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    let remote: Map<string, RemoteRepo> | null = null;
    try {
      const c = await d.connections.get(ctx, connectionId);
      if (c) remote = new Map((await d.hosts.forProvider(c.provider).listRepos(ctx, c)).map((r) => [r.fullName.toLowerCase(), r]));
    } catch (e) {
      out.failed++;
      (d.logger ?? ctx.logger).warn('repository visibility not checked', { connection_id: connectionId, error: e instanceof Error ? e.name : 'unknown' });
    }
    for (const t of list) {
      const r = remote?.get(t.ref.toLowerCase());
      if (!r) {
        if (t.private === undefined) out.unknown++;
        continue;
      }
      if (t.private !== r.private) updates.push({ ...t, private: r.private });
    }
  }
  out.checked = repos.length;
  for (const t of updates) {
    // Visibility only: `active` is left out so the upsert keeps it (contracts v0.9).
    const { active: _active, ...rest } = t;
    await d.targets.upsert(ctx, rest);
    out.changed++;
  }
  if (out.changed || out.unknown || out.failed) (d.logger ?? ctx.logger).info('repository visibility synced', { ...out });
  return out;
}
