import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import type { CommandRunner, GitHubClient, RepoFileEntry, TenantContext } from '@cvecatcher/contracts';
import { classifyEntry, DEFAULT_MAX_FILE_BYTES, parseLsTreeZ, writeRepoFile, type FileCheckoutSkip } from './files.js';

export interface LocalCheckoutGitHubClientOptions {
  /**
   * When set, the client also offers checkoutFiles / changedPaths over the local git repository (`git ls-tree`
   * + `git cat-file`, committed content at `ref`), so dev workers exercise the same dependency-file path as
   * production. Without it those members are absent and callers use checkout() (the working tree, as the CLI needs).
   */
  commands?: CommandRunner;
  /** Parent dir for dependency-file checkouts. Default os.tmpdir(). */
  checkoutRoot?: string;
  /** Skip (and report) files larger than this. Default 20 MB. */
  maxFileBytes?: number;
}

type CheckoutFiles = NonNullable<GitHubClient['checkoutFiles']>;
type ChangedPaths = NonNullable<GitHubClient['changedPaths']>;
const REF_RE = /^(?!-)(?!.*\.\.)[A-Za-z0-9._\/+@^{}~-]+$/;
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * GitHubClient over local checkouts ("owner/repo" -> directory). For the CLI and for dev/dogfood workers
 * (VC_DEV_LOCAL_REPOS): inventory (cdxgen) and ownership (CODEOWNERS, ownership.yaml) run unchanged against disk.
 * checkout() returns the directory itself and never deletes it. Merging is not available.
 */
export class LocalCheckoutGitHubClient implements GitHubClient {
  private readonly roots: Map<string, string>;
  /** Present only with `commands` (see LocalCheckoutGitHubClientOptions). */
  readonly checkoutFiles?: CheckoutFiles;
  readonly changedPaths?: ChangedPaths;
  constructor(repos: Record<string, string>, private readonly opts: LocalCheckoutGitHubClientOptions = {}) {
    this.roots = new Map(Object.entries(repos).map(([repo, dir]) => [repo.toLowerCase(), resolve(dir)]));
    if (opts.commands) {
      const commands = opts.commands;
      this.checkoutFiles = (ctx, repo, ref, match) => this.gitCheckoutFiles(commands, ctx, repo, ref, match);
      this.changedPaths = (ctx, repo, base, head) => this.gitChangedPaths(commands, ctx, repo, base, head);
    }
  }
  private root(repo: string): string {
    const r = this.roots.get(repo.toLowerCase());
    if (!r) throw new Error(`LocalCheckoutGitHubClient: no local checkout configured for ${repo}`);
    return r;
  }
  async readFile(_ctx: TenantContext, repo: string, path: string): Promise<string | null> {
    const root = this.root(repo);
    const full = resolve(root, path);
    if (full !== root && !full.startsWith(root + sep)) return null; // never escape the checkout
    try {
      return await readFile(full, 'utf8');
    } catch {
      return null;
    }
  }
  async listRepoTeams(): Promise<{ slug: string; permission: 'admin' | 'maintain' | 'push' | 'pull' }[]> {
    return [];
  }
  async mergePullRequest(): Promise<void> {
    throw new Error('LocalCheckoutGitHubClient: merging is not available for local checkouts');
  }
  async checkout(_ctx: TenantContext, repo: string): Promise<{ path: string; cleanup(): Promise<void> }> {
    return { path: this.root(repo), cleanup: async () => {} };
  }

  private async git(commands: CommandRunner, repo: string, args: string[]): Promise<{ ok: boolean; stdout: string }> {
    const r = await commands.run({ bin: 'git', args: ['-C', this.root(repo), ...args], env: { GIT_LITERAL_PATHSPECS: '1', GIT_TERMINAL_PROMPT: '0' }, timeoutMs: 5 * 60_000 });
    return { ok: r.exitCode === 0, stdout: r.stdout };
  }

  private async gitCheckoutFiles(
    commands: CommandRunner, ctx: TenantContext, repo: string, ref: string, match: (path: string) => boolean,
  ): Promise<{ path: string; commit: string; files: RepoFileEntry[]; skipped: FileCheckoutSkip[]; via: 'local-git'; cleanup(): Promise<void> }> {
    if (!REF_RE.test(ref)) throw new Error('invalid git ref');
    const rev = await this.git(commands, repo, ['rev-parse', '--verify', '-q', `${ref}^{commit}`]);
    const commit = rev.stdout.trim().toLowerCase();
    if (!rev.ok || !/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(commit)) throw new Error(`LocalCheckoutGitHubClient: cannot resolve ${ref} in ${repo}`);
    const tree = await this.git(commands, repo, ['ls-tree', '-r', '-z', '--full-tree', commit]);
    if (!tree.ok) throw new Error(`LocalCheckoutGitHubClient: cannot list ${repo} at ${commit}`);
    const dir = await mkdtemp(join(this.opts.checkoutRoot ?? tmpdir(), 'vc-files-'));
    let cleaned = false;
    const cleanup = async () => { if (!cleaned) { cleaned = true; await rm(dir, { recursive: true, force: true }); } };
    try {
      const maxFile = this.opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
      const files: RepoFileEntry[] = [];
      const skipped: FileCheckoutSkip[] = [];
      for (const e of parseLsTreeZ(tree.stdout)) {
        const c = classifyEntry(e, match);
        if (c === 'ignore') continue;
        if (c !== 'write') { skipped.push({ path: e.path, reason: c }); continue; }
        // Dependency files are text; the runner returns stdout as UTF-8.
        const blob = await this.git(commands, repo, ['cat-file', 'blob', e.sha]);
        if (!blob.ok) throw new Error(`LocalCheckoutGitHubClient: cannot read a blob of ${repo}`);
        const content = new TextEncoder().encode(blob.stdout);
        if (content.byteLength > maxFile) { skipped.push({ path: e.path, reason: 'too-large' }); continue; }
        await writeRepoFile(dir, e.path, content);
        files.push({ path: e.path, blobSha: e.sha, size: content.byteLength });
      }
      ctx.logger.info('dependency files checked out', { repo, via: 'local-git', files: files.length, skipped: skipped.length });
      return { path: dir, commit, files: files.sort((a, b) => cmp(a.path, b.path)), skipped: skipped.sort((a, b) => cmp(a.path, b.path)), via: 'local-git', cleanup };
    } catch (e) {
      await cleanup();
      throw e;
    }
  }

  private async gitChangedPaths(commands: CommandRunner, _ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null> {
    if (!REF_RE.test(base) || !REF_RE.test(head) || /^0+$/.test(base)) return null;
    // Only a fast-forward has an exact answer (a force push rewrote history).
    const ff = await this.git(commands, repo, ['merge-base', '--is-ancestor', base, head]);
    if (!ff.ok) return null;
    const diff = await this.git(commands, repo, ['diff', '--name-only', '-z', '--no-renames', base, head]);
    if (!diff.ok) return null;
    return [...new Set(diff.stdout.split('\0').filter(Boolean))].sort(cmp);
  }
}

/** Parses "owner/a=/path/a,owner/b=/path/b". */
export function parseLocalRepos(spec: string | undefined): Record<string, string> | undefined {
  if (!spec?.trim()) return undefined;
  const out: Record<string, string> = {};
  for (const part of spec.split(',')) {
    const [repo, dir] = part.split('=').map((x) => x?.trim());
    if (repo && dir && /^[\w.-]+\/[\w.-]+$/.test(repo)) out[repo] = dir;
  }
  return Object.keys(out).length ? out : undefined;
}
