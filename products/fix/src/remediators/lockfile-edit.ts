// Our own pinned-version bump for ecosystems Renovate cannot update.
// Hackage: Renovate's haskell-cabal manager edits .cabal ranges only, never cabal.project.freeze, so a Hackage finding
// had a fix version but no PR. This remediator changes exactly one pin line, pushes a branch and opens (or reuses) the
// PR. Deterministic edit; the token only ever reaches git and the API, never a log or an error.
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type {
  CommandRunner, Ecosystem, GitHostRegistry, GitProviderKey, HttpClient, RemediationOutcome, RemediationRef, RemediationRequest, Remediator, RemediatorKey, SecretStore,
} from '@cvecatcher/contracts';
import { cloneUrl, defaultTokenSecret, gitAuthorization, hostBase, isPrHost, providerOf, pullRequestUrl, type HostAccess, type HostAccessResolver, type PrHostKey } from './hosts.js';
import { findingMarker } from './renovate-config.js';
import { MissingSecretError } from './renovate.js';

/** The result of editing one lockfile. */
export type PinEdit = { kind: 'edited'; content: string } | { kind: 'already'; version: string } | { kind: 'not-found' };

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * cabal.project.freeze: `constraints: any.aeson ==2.1.2.1,` (first line) and `             any.text ==2.0.2,` (others).
 * Only the `==<version>` pin of the named package changes; flag lines (`any.aeson +ordered-keymap`) are left alone.
 */
export function bumpCabalFreeze(content: string, name: string, to: string): PinEdit {
  const re = new RegExp(`((?:^|[\\s,:])(?:any\\.)?${escapeRe(name)}\\s*==\\s*)([0-9][0-9.]*)(?=\\s*(?:,|$))`, 'm');
  const m = re.exec(content);
  if (!m) return { kind: 'not-found' };
  if (m[2] === to) return { kind: 'already', version: to };
  return { kind: 'edited', content: content.slice(0, m.index) + m[1] + to + content.slice(m.index + m[0].length) };
}

interface Editor {
  ecosystem: Ecosystem;
  matches(manifestPath: string): boolean;
  edit(content: string, name: string, to: string): PinEdit;
}

/** The lockfiles this remediator can edit. stack.yaml.lock is not one: its pins carry pantry hashes we cannot compute. */
export const LOCKFILE_EDITORS: readonly Editor[] = [
  { ecosystem: 'hackage', matches: (p) => /(^|\/)cabal\.project(\.[^/]+)?\.freeze$/.test(p), edit: bumpCabalFreeze },
];

export interface LockfileEditRemediatorOptions {
  runner: CommandRunner;
  http: HttpClient;
  secrets: SecretStore;
  /** SecretStore name of the GitHub token. Default "github.token". */
  tokenSecretName?: string;
  /** GitHub API base. Default https://api.github.com. */
  apiBase?: string;
  /** git host for clone/push. Default github.com. */
  gitHost?: string;
  /** The Git host. Default: Target.provider (absent = 'github'). */
  provider?: GitProviderKey;
  /** Self-managed base URL for non-GitHub hosts. Default: HostAccess.host, else Target.host. */
  host?: string;
  /** Credentials for non-GitHub hosts. Absent: SecretStore "<provider>.token". */
  access?: HostAccessResolver;
  /** Opens the PR on non-GitHub hosts (GitHostClient.openPullRequest). Required for them; GitHub uses the REST API above. */
  git?: Pick<GitHostRegistry, 'forTarget'>;
}

/** Base env for git on other hosts (same as platform-core): no prompts, no system config, https/ssh only. */
const HOST_GIT_ENV = { GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', GIT_ALLOW_PROTOCOL: 'https:ssh' } as const;

const branchFor = (name: string, to: string) => `cvecatcher/${name}-${to}`.replace(/[^A-Za-z0-9._/-]/g, '-');

function prBody(req: RemediationRequest, name: string, to: string, path: string): string {
  return [findingMarker(req.finding.id), '', req.context.trim() || `Security fix: ${req.finding.advisoryId}`, '',
    `Pins \`${name}\` to \`${to}\` in \`${path}\` (cvecatcher lockfile edit: Renovate has no manager for this file). Re-run the project's build or \`cabal freeze\` if other pins depend on it.`].join('\n');
}

const redact = (s: string, secret: string) => (secret ? s.split(secret).join('[REDACTED]') : s);

export class LockfileEditRemediator implements Remediator {
  readonly key: RemediatorKey = 'lockfile-edit';
  constructor(private readonly opts: LockfileEditRemediatorOptions) {}

  private editorFor(req: RemediationRequest): Editor | undefined {
    const a = req.finding.asset;
    const path = a.location.manifestPath;
    return path ? LOCKFILE_EDITORS.find((e) => e.ecosystem === a.ecosystem && e.matches(path)) : undefined;
  }

  /** GitHub always; another PR host only when a GitHostRegistry can open its PR. */
  private servable(provider: GitProviderKey): provider is PrHostKey {
    return provider === 'github' || (isPrHost(provider) && !!this.opts.git);
  }

  supports(req: RemediationRequest): boolean {
    return this.servable(providerOf(req.target, this.opts.provider)) && req.target.kind === 'repo' && !req.fix.parent && !!this.editorFor(req);
  }

  async propose(req: RemediationRequest): Promise<RemediationOutcome> {
    const editor = this.editorFor(req);
    if (!editor) throw new Error('lockfile-edit: no editor for this finding');
    const provider = providerOf(req.target, this.opts.provider);
    if (!this.servable(provider)) throw new Error(`lockfile-edit: cannot open pull requests on ${provider} (no host client configured)`);
    if (provider !== 'github') return this.proposeOnHost(req, provider, editor);
    const token = await this.opts.secrets.get(req.ctx.tenantId, this.opts.tokenSecretName ?? 'github.token');
    if (!token) throw new MissingSecretError(this.opts.tokenSecretName ?? 'github.token');
    const repo = req.target.ref;
    const base = req.target.defaultBranch ?? 'main';
    const path = req.finding.asset.location.manifestPath!;
    const name = req.finding.asset.name;
    const to = req.fix.targetVersion;
    const branch = branchFor(name, to);
    const dir = await mkdtemp(join(tmpdir(), 'vc-lockfile-edit-'));
    const git = async (args: string[], cwd?: string) => {
      const r = await this.opts.runner.run({ bin: 'git', args, ...(cwd ? { cwd } : {}), timeoutMs: 120_000, env: { GIT_TERMINAL_PROMPT: '0' } });
      if (r.exitCode !== 0) throw new Error(`lockfile-edit: git ${args[0]} failed (exit ${r.exitCode}): ${redact(`${r.stderr}`.slice(-400), token)}`);
      return r;
    };
    try {
      const remote = `https://x-access-token:${token}@${this.opts.gitHost ?? 'github.com'}/${repo}.git`;
      await git(['clone', '--depth', '1', '--branch', base, remote, dir]);
      const file = join(dir, path);
      const edit = editor.edit(await readFile(file, 'utf8'), name, to);
      if (edit.kind === 'already') return { kind: 'noop', reason: `${path} already pins ${name} ${to}` };
      if (edit.kind === 'not-found') throw new Error(`lockfile-edit: ${name} is not pinned in ${path}`);
      await writeFile(file, edit.content);
      await git(['checkout', '-b', branch], dir);
      await git(['add', '--', path], dir);
      await git(['-c', 'user.name=cvecatcher', '-c', 'user.email=cvecatcher@users.noreply.github.com',
        'commit', '-m', `Update ${name} to ${to} (${req.finding.advisoryId})`], dir);
      await git(['push', '--force', 'origin', `HEAD:refs/heads/${branch}`], dir);
      return await this.openPr(req, token, repo, base, branch, name, to, path);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  /** WP-103 (was apps/worker HostLockfileEditRemediator): credential in git's env only, PR through the host client. */
  private async proposeOnHost(req: RemediationRequest, provider: Exclude<PrHostKey, 'github'>, editor: Editor): Promise<RemediationOutcome> {
    const client = this.opts.git!.forTarget(req.target);
    if (!client.openPullRequest) throw new Error(`lockfile-edit: ${provider} cannot open pull requests`);
    let access: HostAccess;
    if (this.opts.access) access = await this.opts.access(req, provider);
    else {
      const name = defaultTokenSecret(provider);
      const token = await this.opts.secrets.get(req.ctx.tenantId, name);
      if (!token) throw new MissingSecretError(name);
      access = { token };
    }
    const host = access.host || this.opts.host || req.target.host || undefined;
    const repo = req.target.ref;
    const url = cloneUrl(provider, host, repo);
    const env: Record<string, string> = {
      ...HOST_GIT_ENV, GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: `http.${new URL(hostBase(provider, host)).origin}/.extraheader`,
      GIT_CONFIG_VALUE_0: `AUTHORIZATION: ${gitAuthorization(provider, access)}`,
    };
    const base = req.target.defaultBranch ?? 'main';
    const path = req.finding.asset.location.manifestPath!;
    const name = req.finding.asset.name;
    const to = req.fix.targetVersion;
    const branch = branchFor(name, to);
    const dir = await mkdtemp(join(tmpdir(), 'vc-lockfile-edit-'));
    const git = async (args: string[], cwd?: string) => {
      const r = await this.opts.runner.run({ bin: 'git', args, ...(cwd ? { cwd } : {}), timeoutMs: 120_000, env });
      // No stderr: it can echo the remote URL; the exit code is enough to retry or investigate.
      if (r.exitCode !== 0) throw new Error(`lockfile-edit: git ${args[0]} failed (exit ${r.exitCode})`);
      return r;
    };
    try {
      await git(['clone', '--depth', '1', '--branch', base, '--', url, dir]);
      const file = join(dir, path);
      const edit = editor.edit(await readFile(file, 'utf8'), name, to);
      if (edit.kind === 'already') return { kind: 'noop', reason: `${path} already pins ${name} ${to}` };
      if (edit.kind === 'not-found') throw new Error(`lockfile-edit: ${name} is not pinned in ${path}`);
      await writeFile(file, edit.content);
      await git(['checkout', '-b', branch], dir);
      await git(['add', '--', path], dir);
      await git(['-c', 'user.name=cvecatcher', '-c', 'user.email=cvecatcher@users.noreply.invalid', 'commit', '-m', `Update ${name} to ${to} (${req.finding.advisoryId})`], dir);
      await git(['push', '--force', 'origin', `HEAD:refs/heads/${branch}`], dir);
      const pr = await client.openPullRequest(req.ctx, repo, { base, head: branch, title: `Update ${name} to ${to}`, body: prBody(req, name, to, path) });
      req.ctx.logger.info('host pull request ready', { provider, pr: pr.number });
      // The link comes from pullRequestUrl (one shape per host), not from whatever the client echoed.
      return this.ref(provider, pr.number, pullRequestUrl(provider, host, repo, pr.number), branch);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  private ref(provider: PrHostKey, n: number, url: string, branch: string): RemediationRef {
    return { kind: 'pr', provider, id: String(n), url, branch, aiAuthored: false, remediator: this.key };
  }

  private async openPr(req: RemediationRequest, token: string, repo: string, base: string, branch: string, name: string, to: string, path: string): Promise<RemediationOutcome> {
    const api = (this.opts.apiBase ?? 'https://api.github.com').replace(/\/+$/, '');
    const headers = { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'content-type': 'application/json' };
    const body = prBody(req, name, to, path);
    const res = await this.opts.http.request({
      method: 'POST', url: `${api}/repos/${repo}/pulls`, headers,
      body: JSON.stringify({ title: `Update ${name} to ${to}`, head: branch, base, body }),
    });
    let pr: { number?: number; html_url?: string } | undefined;
    if (res.status === 201) pr = JSON.parse(new TextDecoder().decode(res.body)) as typeof pr;
    else if (res.status === 422) {
      // A PR for this branch already exists (an earlier run): the force-push updated it.
      const owner = repo.split('/')[0];
      const list = await this.opts.http.request({ method: 'GET', url: `${api}/repos/${repo}/pulls?state=open&head=${owner}:${encodeURIComponent(branch)}`, headers });
      pr = (JSON.parse(new TextDecoder().decode(list.body)) as { number?: number; html_url?: string }[])[0];
    }
    if (!pr?.number || !pr.html_url) throw new Error(`lockfile-edit: could not open a pull request (HTTP ${res.status})`);
    return this.ref('github', pr.number, pr.html_url, branch);
  }
}
