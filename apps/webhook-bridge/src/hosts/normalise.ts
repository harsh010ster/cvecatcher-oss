/**
 * Host webhook payloads -> contracts v0.8 `GitHostEvent` (+ the few extras the bridge needs to act on them).
 * Pure functions over the parsed JSON; nothing here does I/O or trusts the payload beyond reading fields.
 *
 * `connectionAccount` convention (must equal `GitConnection.account` written by the connect flow):
 *   github: installation id | gitlab: top-level namespace path | bitbucket: workspace slug |
 *   azure-devops: organization name | gitea: repository owner login. Lower-cased except the numeric GitHub id.
 * `host` is the self-managed origin (https://gitlab.example.com); absent for the provider's public cloud.
 */
import type { CommitStatus, GitHostEvent } from '@cvecatcher/contracts';
import type { HostProvider } from './verify.js';

export interface PushCommitPaths {
  added?: string[];
  modified?: string[];
  removed?: string[];
}

export interface NormalisedDelivery {
  event: GitHostEvent;
  host?: string;
  /** Default branch name as the payload states it (absent: Bitbucket push; the target's defaultBranch is used). */
  defaultBranch?: string;
  push?: { forced?: boolean; created?: boolean; deleted?: boolean; size?: number; commits?: PushCommitPaths[] };
  pr?: { body?: string | null; headRef?: string | null };
  ci?: { branch?: string | null; prNumbers: number[]; url?: string; summary?: string };
}

export type NormaliseResult = { ok: true; value: NormalisedDelivery } | { ok: false; reason: string };

const ignore = (reason: string): NormaliseResult => ({ ok: false, reason });
const ok = (value: NormalisedDelivery): NormaliseResult => ({ ok: true, value });

type Json = Record<string, unknown>;
const rec = (v: unknown): Json | undefined => (typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Json) : undefined);
const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 ? v : undefined);
const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isInteger(v) ? v : undefined);
const path = (o: unknown, ...keys: string[]): unknown => keys.reduce<unknown>((acc, k) => rec(acc)?.[k], o);

export const CLOUD_ORIGINS: Record<HostProvider, string> = {
  github: 'https://github.com',
  gitlab: 'https://gitlab.com',
  bitbucket: 'https://bitbucket.org',
  'azure-devops': 'https://dev.azure.com',
  gitea: 'https://gitea.com',
};

/** Self-managed origin from a web URL in the payload; undefined for the public cloud or an unparsable URL. */
export function hostOf(provider: HostProvider, webUrl: string | undefined): string | undefined {
  if (!webUrl) return undefined;
  try {
    const origin = new URL(webUrl).origin.toLowerCase();
    return origin === CLOUD_ORIGINS[provider] || origin === 'null' ? undefined : origin;
  } catch {
    return undefined;
  }
}

const SHA = /^[0-9a-f]{40,64}$/i;
const ZERO = /^0+$/;
export const isRealSha = (s: string | undefined): s is string => !!s && SHA.test(s) && !ZERO.test(s);

function commits(v: unknown): PushCommitPaths[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const strs = (x: unknown) => (Array.isArray(x) ? x.filter((p): p is string => typeof p === 'string') : undefined);
  return v.map((c) => {
    const o = rec(c) ?? {};
    const out: PushCommitPaths = {};
    const a = strs(o['added']);
    const m = strs(o['modified']);
    const r = strs(o['removed']);
    if (a) out.added = a;
    if (m) out.modified = m;
    if (r) out.removed = r;
    return out;
  });
}

// ---------------------------------------------------------------- GitLab

const GITLAB_MR_ACTIONS: Record<string, 'opened' | 'closed' | 'merged' | 'updated'> = { open: 'opened', reopen: 'opened', close: 'closed', merge: 'merged', update: 'updated' };

export function normaliseGitLab(eventHeader: string | undefined, p: Json): NormaliseResult {
  const project = rec(p['project']);
  const repo = str(project?.['path_with_namespace']);
  if (!repo) return ignore('no project');
  const account = repo.split('/')[0]!.toLowerCase();
  const host = hostOf('gitlab', str(project?.['web_url']));
  const base = { provider: 'gitlab' as const, connectionAccount: account, repo };
  const kind = str(p['object_kind']) ?? eventHeader;
  if (kind === 'push' || eventHeader === 'Push Hook') {
    const ref = str(p['ref']);
    const before = str(p['before']) ?? '';
    const after = str(p['after']) ?? '';
    if (!ref) return ignore('no ref');
    const c = commits(p['commits']);
    const size = num(p['total_commits_count']);
    return ok({
      event: { kind: 'push', ...base, ref, before, after },
      ...(host ? { host } : {}),
      ...(str(project?.['default_branch']) ? { defaultBranch: str(project?.['default_branch'])! } : {}),
      push: { created: ZERO.test(before), deleted: ZERO.test(after), ...(size !== undefined ? { size } : {}), ...(c ? { commits: c } : {}) },
    });
  }
  if (kind === 'merge_request' || eventHeader === 'Merge Request Hook') {
    const a = rec(p['object_attributes']);
    const iid = num(a?.['iid']);
    const action = GITLAB_MR_ACTIONS[str(a?.['action']) ?? ''];
    if (iid === undefined || !action) return ignore('merge request action not handled');
    return ok({
      event: { kind: 'pull-request', ...base, number: iid, action },
      ...(host ? { host } : {}),
      pr: { body: typeof a?.['description'] === 'string' ? (a['description'] as string) : null, headRef: str(a?.['source_branch']) ?? null },
    });
  }
  if (kind === 'pipeline' || eventHeader === 'Pipeline Hook') {
    const a = rec(p['object_attributes']);
    const sha = str(a?.['sha']);
    if (!sha) return ignore('no sha');
    const status = str(a?.['status']);
    const state: CommitStatus['state'] =
      status === 'success' ? 'success' : status === 'failed' || status === 'canceled' ? 'failure' : status === 'running' || status === 'pending' || status === 'created' ? 'pending' : 'none';
    const mr = num(path(p, 'merge_request', 'iid'));
    const url = str(path(p, 'object_attributes', 'url'));
    return ok({
      event: { kind: 'ci-status', ...base, sha, state },
      ...(host ? { host } : {}),
      ci: { branch: str(a?.['ref']) ?? null, prNumbers: mr !== undefined ? [mr] : [], ...(url ? { url } : {}), summary: `pipeline ${status ?? 'unknown'}` },
    });
  }
  return ignore(`unhandled event ${kind ?? 'unknown'}`);
}

// ---------------------------------------------------------------- Bitbucket Cloud

export function normaliseBitbucket(eventKey: string | undefined, p: Json): NormaliseResult {
  const repository = rec(p['repository']);
  const repo = str(repository?.['full_name']);
  if (!repo) return ignore('no repository');
  const account = (str(path(repository, 'workspace', 'slug')) ?? repo.split('/')[0]!).toLowerCase();
  const base = { provider: 'bitbucket' as const, connectionAccount: account, repo };
  const mainbranch = str(path(repository, 'mainbranch', 'name'));
  if (eventKey === 'repo:push') {
    const changes = path(p, 'push', 'changes');
    const change = Array.isArray(changes) ? rec(changes.find((c) => path(c, 'new', 'type') === 'branch' || path(c, 'old', 'type') === 'branch')) : undefined;
    if (!change) return ignore('no branch change');
    const name = str(path(change, 'new', 'name')) ?? str(path(change, 'old', 'name'));
    if (!name) return ignore('no branch name');
    const after = str(path(change, 'new', 'target', 'hash')) ?? '';
    const before = str(path(change, 'old', 'target', 'hash')) ?? '';
    return ok({
      event: { kind: 'push', ...base, ref: `refs/heads/${name}`, before, after },
      ...(mainbranch ? { defaultBranch: mainbranch } : {}),
      // Bitbucket lists commits without paths: the bridge asks the host (changedPaths) or runs the inventory.
      push: { created: change['created'] === true || !before, deleted: change['closed'] === true || !after, forced: change['forced'] === true },
    });
  }
  if (eventKey?.startsWith('pullrequest:')) {
    const pr = rec(p['pullrequest']);
    const id = num(pr?.['id']);
    const map: Record<string, 'opened' | 'closed' | 'merged' | 'updated'> = {
      'pullrequest:created': 'opened',
      'pullrequest:updated': 'updated',
      'pullrequest:fulfilled': 'merged',
      'pullrequest:rejected': 'closed',
    };
    const action = map[eventKey];
    if (id === undefined || !action) return ignore('pull request event not handled');
    return ok({
      event: { kind: 'pull-request', ...base, number: id, action },
      pr: { body: typeof pr?.['description'] === 'string' ? (pr['description'] as string) : null, headRef: str(path(pr, 'source', 'branch', 'name')) ?? null },
    });
  }
  if (eventKey === 'repo:commit_status_updated' || eventKey === 'repo:commit_status_created') {
    const cs = rec(p['commit_status']);
    const sha = str(path(cs, 'commit', 'hash'));
    if (!sha) return ignore('no commit');
    const st = str(cs?.['state']);
    const state: CommitStatus['state'] = st === 'SUCCESSFUL' ? 'success' : st === 'FAILED' || st === 'STOPPED' ? 'failure' : st === 'INPROGRESS' ? 'pending' : 'none';
    const url = str(cs?.['url']);
    return ok({
      event: { kind: 'ci-status', ...base, sha, state },
      ci: { branch: str(cs?.['refname']) ?? null, prNumbers: [], ...(url ? { url } : {}), summary: `${str(cs?.['name']) ?? 'build'} ${st ?? 'unknown'}`.slice(0, 200) },
    });
  }
  return ignore(`unhandled event ${eventKey ?? 'unknown'}`);
}

// ---------------------------------------------------------------- Azure DevOps

/** Organization from an Azure DevOps URL (dev.azure.com/{org}/... or {org}.visualstudio.com). */
export function azureOrg(url: string | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const u = new URL(url);
    if (u.hostname.toLowerCase() === 'dev.azure.com') return u.pathname.split('/').filter(Boolean)[0]?.toLowerCase();
    const m = /^([a-z0-9-]+)\.visualstudio\.com$/i.exec(u.hostname);
    return m?.[1]?.toLowerCase();
  } catch {
    return undefined;
  }
}

const stripHeads = (ref: string | undefined) => (ref?.startsWith('refs/heads/') ? ref.slice('refs/heads/'.length) : ref);

export function normaliseAzureDevOps(p: Json): NormaliseResult {
  const eventType = str(p['eventType']);
  const resource = rec(p['resource']);
  const repository = rec(resource?.['repository']);
  const org = azureOrg(str(repository?.['url']) ?? str(repository?.['remoteUrl']) ?? str(resource?.['url']));
  const project = str(path(repository, 'project', 'name'));
  const name = str(repository?.['name']);
  if (!org || !project || !name) return ignore('no repository');
  const repo = `${org}/${project}/${name}`;
  const base = { provider: 'azure-devops' as const, connectionAccount: org, repo };
  const defaultBranch = stripHeads(str(repository?.['defaultBranch']));
  if (eventType === 'git.push') {
    const updates = resource?.['refUpdates'];
    const u = Array.isArray(updates) ? rec(updates.find((x) => str(rec(x)?.['name'])?.startsWith('refs/heads/'))) : undefined;
    if (!u) return ignore('no branch update');
    const before = str(u['oldObjectId']) ?? '';
    const after = str(u['newObjectId']) ?? '';
    return ok({
      event: { kind: 'push', ...base, ref: str(u['name'])!, before, after },
      ...(defaultBranch ? { defaultBranch } : {}),
      push: { created: ZERO.test(before), deleted: ZERO.test(after) },
    });
  }
  if (eventType?.startsWith('git.pullrequest.')) {
    const id = num(resource?.['pullRequestId']);
    const status = str(resource?.['status']);
    const action: 'opened' | 'closed' | 'merged' | 'updated' | undefined =
      eventType === 'git.pullrequest.created' ? 'opened'
        : eventType === 'git.pullrequest.merged' || status === 'completed' ? 'merged'
          : status === 'abandoned' ? 'closed'
            : eventType === 'git.pullrequest.updated' ? 'updated' : undefined;
    if (id === undefined || !action) return ignore('pull request event not handled');
    return ok({
      event: { kind: 'pull-request', ...base, number: id, action },
      pr: { body: typeof resource?.['description'] === 'string' ? (resource['description'] as string) : null, headRef: stripHeads(str(resource?.['sourceRefName'])) ?? null },
    });
  }
  if (eventType === 'build.complete') {
    const sha = str(resource?.['sourceVersion']);
    if (!sha) return ignore('no source version');
    const result = str(resource?.['result']);
    const state: CommitStatus['state'] = result === 'succeeded' || result === 'partiallySucceeded' ? 'success' : result === 'failed' || result === 'canceled' ? 'failure' : 'none';
    const branch = str(resource?.['sourceBranch']);
    const prMatch = branch ? /^refs\/pull\/(\d+)\/merge$/.exec(branch) : null;
    const url = str(path(resource, '_links', 'web', 'href'));
    return ok({
      event: { kind: 'ci-status', ...base, sha, state },
      ci: { branch: prMatch ? null : (stripHeads(branch) ?? null), prNumbers: prMatch ? [Number(prMatch[1])] : [], ...(url ? { url } : {}), summary: `build ${result ?? 'unknown'}` },
    });
  }
  return ignore(`unhandled event ${eventType ?? 'unknown'}`);
}

// ---------------------------------------------------------------- Gitea (GitHub-like payloads)

export function normaliseGitea(eventHeader: string | undefined, p: Json): NormaliseResult {
  const repository = rec(p['repository']);
  const repo = str(repository?.['full_name']);
  if (!repo) return ignore('no repository');
  const account = (str(path(repository, 'owner', 'login')) ?? str(path(repository, 'owner', 'username')) ?? repo.split('/')[0]!).toLowerCase();
  const host = hostOf('gitea', str(repository?.['html_url']));
  const base = { provider: 'gitea' as const, connectionAccount: account, repo };
  const defaultBranch = str(repository?.['default_branch']);
  const h = host ? { host } : {};
  if (eventHeader === 'push') {
    const ref = str(p['ref']);
    if (!ref) return ignore('no ref');
    const before = str(p['before']) ?? '';
    const after = str(p['after']) ?? '';
    const c = commits(p['commits']);
    const size = num(p['total_commits']);
    return ok({
      event: { kind: 'push', ...base, ref, before, after },
      ...h,
      ...(defaultBranch ? { defaultBranch } : {}),
      push: { created: ZERO.test(before), deleted: ZERO.test(after), ...(size !== undefined ? { size } : {}), ...(c ? { commits: c } : {}) },
    });
  }
  if (eventHeader === 'pull_request') {
    const pr = rec(p['pull_request']);
    const n = num(p['number']) ?? num(pr?.['number']);
    const a = str(p['action']);
    const action: 'opened' | 'closed' | 'merged' | 'updated' | undefined =
      a === 'closed' ? (pr?.['merged'] === true ? 'merged' : 'closed') : a === 'opened' || a === 'reopened' ? 'opened' : a === 'synchronized' || a === 'edited' ? 'updated' : undefined;
    if (n === undefined || !action) return ignore('pull request action not handled');
    return ok({ event: { kind: 'pull-request', ...base, number: n, action }, ...h, pr: { body: typeof pr?.['body'] === 'string' ? (pr['body'] as string) : null, headRef: str(path(pr, 'head', 'ref')) ?? null } });
  }
  if (eventHeader === 'status') {
    const sha = str(p['sha']);
    if (!sha) return ignore('no sha');
    const st = str(p['state']);
    const state: CommitStatus['state'] = st === 'success' ? 'success' : st === 'failure' || st === 'error' ? 'failure' : st === 'pending' ? 'pending' : 'none';
    const branches = p['branches'];
    const branch = Array.isArray(branches) ? str(rec(branches[0])?.['name']) : undefined;
    const url = str(p['target_url']);
    return ok({ event: { kind: 'ci-status', ...base, sha, state }, ...h, ci: { branch: branch ?? null, prNumbers: [], ...(url ? { url } : {}), summary: `${str(p['context']) ?? 'status'} ${st ?? 'unknown'}`.slice(0, 200) } });
  }
  return ignore(`unhandled event ${eventHeader ?? 'unknown'}`);
}

/** Entry point: provider + headers + parsed body. GitHub is handled by the existing GitHubWebhookHandler (see handler.ts). */
export function normaliseDelivery(provider: Exclude<HostProvider, 'github'>, headers: Record<string, string | undefined>, payload: Json): NormaliseResult {
  switch (provider) {
    case 'gitlab':
      return normaliseGitLab(headers['x-gitlab-event'], payload);
    case 'bitbucket':
      return normaliseBitbucket(headers['x-event-key'], payload);
    case 'azure-devops':
      return normaliseAzureDevOps(payload);
    case 'gitea':
      return normaliseGitea(headers['x-gitea-event'] ?? headers['x-gogs-event'], payload);
  }
}
