import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Clock, CommandRunner, GitConnection, GitConnectionStore, GitHostClient, HttpClient, RemoteRepo, SecretStore, TenantContext } from '@cvecatcher/contracts';
import { DEFAULT_MAX_CHECKOUT_BYTES, DEFAULT_MAX_FILE_BYTES } from '../github/files.js';
import { basicAuth } from './base.js';
import { GitConnectionResolver, type GitConnectionBinding, type GitCredential } from './credentials.js';
import { GitConnectionMissingError } from './errors.js';
import { gitAuthEnv, gitCheckoutFiles, gitRemoteDefaultBranch, gitShallowCheckout, parseGitUrl, type GitFileCheckout, type ParsedGitUrl } from './git.js';
import { assertFilePath, assertRef } from './validate.js';

export interface GenericGitClientOptions {
  commands: CommandRunner;
  secrets: SecretStore;
  connections: GitConnectionStore;
  http?: HttpClient;
  clock?: Clock;
  checkoutRoot?: string;
  maxFileBytes?: number;
  maxCheckoutBytes?: number;
  /** Allow public HTTPS URLs without a connection (public repositories). Default true. */
  allowAnonymous?: boolean;
  /** Allow loopback/private hosts (self-hosted deployments only). Default false: user URLs cannot reach internal services. */
  allowPrivateHosts?: boolean;
}

/**
 * Any HTTPS or SSH Git URL, read-only: no pull requests, no CI status, no webhooks, no teams.
 * `repo` is the clone URL itself, or a path below the connection's / bound target's `host`. checkoutFiles never makes a
 * full checkout (blob-less depth-1 fetch + literal-path checkout of the matching files); `checkout()` is the explicit
 * full (depth-1) checkout, for Target.vendoredScan only. Credentials: `deploy-key` connections (SSH key in a 0600 temp
 * file, removed after each call) or `token`/basic over HTTPS (an http.extraheader, never in argv or the URL).
 */
export class GenericGitClient implements GitHostClient {
  readonly key = 'generic' as const;
  private binding: GitConnectionBinding = {};
  private readonly resolver: GitConnectionResolver;
  private readonly root: string;

  constructor(private readonly opts: GenericGitClientOptions) {
    this.root = opts.checkoutRoot ?? tmpdir();
    this.resolver = new GitConnectionResolver({
      provider: 'generic', connections: opts.connections, secrets: opts.secrets,
      ...(opts.http ? { http: opts.http } : {}), ...(opts.clock ? { clock: opts.clock } : {}),
    });
  }

  bind(binding: GitConnectionBinding): this {
    const b: GitConnectionBinding = {};
    if (binding.connectionId) b.connectionId = binding.connectionId;
    if (binding.host) b.host = binding.host;
    return Object.assign(Object.create(Object.getPrototypeOf(this) as object) as this, this, { binding: b });
  }

  private parse(url: string): ParsedGitUrl {
    return parseGitUrl(url, { allowPrivateHosts: this.opts.allowPrivateHosts === true });
  }

  /** Clone URL + credential for a call. */
  private async target(ctx: TenantContext, repo: string): Promise<{ url: ParsedGitUrl; cred: GitCredential | null; label: string }> {
    const looksLikeUrl = repo.includes('://') || /^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:/.test(repo);
    let raw: string | null = looksLikeUrl ? repo : null;
    if (!raw && this.binding.host && /^(https|ssh):\/\//.test(this.binding.host)) {
      // The bound host is usually the repository's own clone URL ("https://github.com/o/r.git") and `repo` names the same
      // repository ("o/r" or "github.com/o/r"): compare without ".git", or the URL gets the repository twice.
      const base = this.binding.host.replace(/\/+$/, '');
      const bare = (s: string) => s.replace(/\/+$/, '').replace(/\.git$/, '').toLowerCase();
      raw = bare(base).endsWith(`/${bare(repo)}`) ? base : `${base}/${repo}`;
    }
    let conn: GitConnection | null = null;
    try {
      conn = await this.resolver.connection(ctx, { ...this.binding, ...(raw ? { host: raw } : {}) }, repo);
    } catch (e) {
      if (!(e instanceof GitConnectionMissingError)) throw e;
    }
    if (!raw) {
      if (!conn?.host) throw new GitConnectionMissingError('generic', this.binding.host);
      raw = `${conn.host.replace(/\/+$/, '')}/${repo}`;
    }
    const url = this.parse(raw);
    if (!conn) {
      if (url.transport === 'ssh' || this.opts.allowAnonymous === false) throw new GitConnectionMissingError('generic', `${url.host}`);
      return { url, cred: null, label: url.path };
    }
    return { url, cred: await this.resolver.credential(ctx, conn), label: url.path };
  }

  private authorization(cred: GitCredential | null): string | null {
    if (!cred) return null;
    switch (cred.kind) {
      case 'token': return basicAuth('x-access-token', cred.token);
      case 'oauth': return basicAuth('x-access-token', cred.accessToken);
      case 'basic': return basicAuth(cred.username, cred.password);
      default: return null;
    }
  }

  private async withGit<T>(ctx: TenantContext, repo: string, fn: (t: { url: ParsedGitUrl; env: Record<string, string>; label: string }) => Promise<T>): Promise<T> {
    const t = await this.target(ctx, repo);
    const auth = await gitAuthEnv(t.url, t.cred, this.authorization(t.cred), this.root, ctx.logger);
    try {
      return await fn({ url: t.url, env: auth.env, label: t.label });
    } finally {
      await auth.cleanup();
    }
  }

  checkoutFiles(ctx: TenantContext, repo: string, ref: string, match: (path: string) => boolean): Promise<GitFileCheckout> {
    assertRef(ref);
    return this.withGit(ctx, repo, (t) => gitCheckoutFiles({
      commands: this.opts.commands, logger: ctx.logger, label: t.label, url: t.url.url, ref, env: t.env, root: this.root,
      maxFileBytes: this.opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES, maxCheckoutBytes: this.opts.maxCheckoutBytes ?? DEFAULT_MAX_CHECKOUT_BYTES,
    }, match));
  }

  /** One file via the same sparse fetch (generic hosts have no contents API). */
  async readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null> {
    const file = assertFilePath(path);
    if (ref !== undefined) assertRef(ref);
    const co = await this.withGit(ctx, repo, (t) => gitCheckoutFiles({
      commands: this.opts.commands, logger: ctx.logger, label: t.label, url: t.url.url, ...(ref ? { ref } : {}), env: t.env, root: this.root,
      maxFileBytes: this.opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES, maxCheckoutBytes: this.opts.maxCheckoutBytes ?? DEFAULT_MAX_CHECKOUT_BYTES,
    }, (p) => p === file));
    try {
      if (!co.files.some((f) => f.path === file)) return null;
      return await readFile(join(co.path, file), 'utf8');
    } finally {
      await co.cleanup();
    }
  }

  checkout(ctx: TenantContext, repo: string, ref: string): Promise<{ path: string; cleanup(): Promise<void> }> {
    assertRef(ref);
    return this.withGit(ctx, repo, (t) => gitShallowCheckout({ commands: this.opts.commands, logger: ctx.logger, label: t.label, url: t.url.url, ref, env: t.env, root: this.root }));
  }

  /** A generic connection is one repository: its `host` is the clone URL. */
  async listRepos(ctx: TenantContext, connection: GitConnection): Promise<RemoteRepo[]> {
    if (!connection.host) return [];
    const bound = this.bind({ connectionId: connection.id });
    return bound.withGit(ctx, connection.host, async (t) => {
      const branch = await gitRemoteDefaultBranch({ commands: this.opts.commands, logger: ctx.logger, label: t.label, url: t.url.url, env: t.env, root: this.root });
      return [{
        provider: 'generic', fullName: t.url.path, defaultBranch: branch ?? 'main', private: true, archived: false,
        webUrl: t.url.transport === 'https' ? t.url.url.replace(/\.git$/, '') : `https://${t.url.host}/${t.url.path}`,
      }];
    });
  }

  async listRepoTeams(): Promise<{ slug: string; permission: 'admin' | 'maintain' | 'push' | 'pull' }[]> {
    return [];
  }
}
