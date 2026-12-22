/**
 * Proof of access: every file we fetch from a customer's repository is logged per workspace (repo, path, commit,
 * when, why), and `AccessLoggingGitHostClient` enforces what each purpose may read:
 *
 *   inventory -> dependency files only (manifests, lockfiles)
 *   ownership -> CODEOWNERS files only
 *   fix       -> dependency files, plus a whole-tree checkout (Renovate needs one to open the PR); logged as "*"
 *
 * A read outside the policy is refused (readFile returns null, checkout throws) and logged as `denied`, so the log
 * shows attempts too. The dependency-file predicate is injected (packages/inventory `isDependencyFile`), because
 * platform-core sits below inventory.
 */
import type { GitConnection, GitHostClient, GitProviderKey, RemoteRepo, TenantContext, TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { iso } from './ledger.js';

export type AccessPurpose = 'inventory' | 'fix' | 'ownership';
export type FileClass = 'dependency' | 'ownership' | 'checkout' | 'other';
export type AccessOutcome = 'read' | 'denied' | 'missing';

export const ACCESS_PURPOSES: readonly AccessPurpose[] = ['inventory', 'fix', 'ownership'];

export interface AccessLogEntry {
  at: string;
  provider: GitProviderKey;
  repo: string;
  /** Repository-relative path, or "*" for a whole-tree checkout. */
  path: string;
  commit: string | null;
  purpose: AccessPurpose;
  fileClass: FileClass;
  outcome: AccessOutcome;
}

export interface AccessLogPage {
  items: (AccessLogEntry & { id: string })[];
  /** Pass as `before` for the next (older) page; null at the end. */
  cursor: string | null;
}

export interface AccessLog {
  record(tenantId: TenantId, entries: readonly AccessLogEntry[]): Promise<void>;
  /** Newest first. */
  list(tenantId: TenantId, opts?: { limit?: number; before?: string }): Promise<AccessLogPage>;
}

/** What each purpose may read. */
export const ACCESS_POLICY: Readonly<Record<AccessPurpose, readonly FileClass[]>> = {
  inventory: ['dependency'],
  ownership: ['ownership'],
  fix: ['dependency', 'checkout'],
};

/** CODEOWNERS locations of every supported host (packages/ownership CODEOWNERS_PATHS_BY_PROVIDER). */
const OWNERSHIP_FILE = /^(?:\.github\/|\.gitlab\/|\.gitea\/|docs\/)?CODEOWNERS$/;

export function classifyPath(path: string, isDependencyFile: (path: string) => boolean): FileClass {
  if (path === '*') return 'checkout';
  if (OWNERSHIP_FILE.test(path)) return 'ownership';
  if (isDependencyFile(path)) return 'dependency';
  return 'other';
}

export function isAllowed(purpose: AccessPurpose, cls: FileClass): boolean {
  return ACCESS_POLICY[purpose].includes(cls);
}

export class AccessDeniedError extends Error {
  constructor(readonly purpose: AccessPurpose, readonly fileClass: FileClass) {
    super(`${purpose} may not read ${fileClass} content`);
    this.name = 'AccessDeniedError';
  }
}

const MAX_PATH = 1024;

export class PgAccessLog implements AccessLog {
  constructor(private readonly db: Db) {}

  async record(tenantId: TenantId, entries: readonly AccessLogEntry[]): Promise<void> {
    if (entries.length === 0) return;
    await this.db.withTenant(tenantId, async (sql) => {
      // Batched: one statement per 500 rows.
      for (let i = 0; i < entries.length; i += 500) {
        const chunk = entries.slice(i, i + 500);
        const params: unknown[] = [];
        const values = chunk.map((e, j) => {
          params.push(tenantId, e.at, e.provider, e.repo, e.path.slice(0, MAX_PATH), e.commit, e.purpose, e.fileClass, e.outcome);
          const b = j * 9;
          return `($${b + 1}, $${b + 2}::timestamptz, $${b + 3}, $${b + 4}, $${b + 5}, $${b + 6}, $${b + 7}, $${b + 8}, $${b + 9})`;
        });
        await sql.query(
          `INSERT INTO repo_access_log (tenant_id, at, provider, repo, path, commit_ref, purpose, file_class, outcome) VALUES ${values.join(', ')}`,
          params,
        );
      }
    });
  }

  async list(tenantId: TenantId, opts: { limit?: number; before?: string } = {}): Promise<AccessLogPage> {
    const limit = Math.min(Math.max(opts.limit ?? 100, 1), 1000);
    const before = opts.before && /^\d{1,19}$/.test(opts.before) ? opts.before : null;
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<{ id: string | number; at: unknown; provider: GitProviderKey; repo: string; path: string; commit_ref: string | null; purpose: AccessPurpose; file_class: FileClass; outcome: AccessOutcome }>(
        `SELECT id, at, provider, repo, path, commit_ref, purpose, file_class, outcome FROM repo_access_log
         WHERE tenant_id = $1 AND ($2::bigint IS NULL OR id < $2::bigint) ORDER BY id DESC LIMIT $3`,
        [tenantId, before, limit + 1],
      ),
    );
    const page = rows.slice(0, limit).map((r) => ({
      id: String(r.id), at: iso(r.at), provider: r.provider, repo: r.repo, path: r.path, commit: r.commit_ref,
      purpose: r.purpose, fileClass: r.file_class, outcome: r.outcome,
    }));
    return { items: page, cursor: rows.length > limit ? page.at(-1)!.id : null };
  }

  /** Retention: rows older than `before` are deleted (default policy: 1 year). */
  async prune(tenantId: TenantId, before: string): Promise<number> {
    const { rows } = await this.db.withTenant(tenantId, (sql) => sql.query(`DELETE FROM repo_access_log WHERE tenant_id = $1 AND at < $2::timestamptz RETURNING 1`, [tenantId, before]));
    return rows.length;
  }
}

/** In-memory AccessLog for tests and the CLI. */
export class MemoryAccessLog implements AccessLog {
  readonly entries = new Map<TenantId, (AccessLogEntry & { id: string })[]>();
  private seq = 0;
  async record(tenantId: TenantId, entries: readonly AccessLogEntry[]): Promise<void> {
    const list = this.entries.get(tenantId) ?? [];
    for (const e of entries) list.push({ ...e, id: String(++this.seq) });
    this.entries.set(tenantId, list);
  }
  async list(tenantId: TenantId, opts: { limit?: number; before?: string } = {}): Promise<AccessLogPage> {
    const limit = opts.limit ?? 100;
    const all = [...(this.entries.get(tenantId) ?? [])].reverse().filter((e) => !opts.before || Number(e.id) < Number(opts.before));
    const items = all.slice(0, limit);
    return { items, cursor: all.length > limit ? items.at(-1)!.id : null };
  }
}

export interface AccessLoggingOptions {
  log: AccessLog;
  purpose: AccessPurpose;
  isDependencyFile: (path: string) => boolean;
  now?: () => string;
  /** 'enforce' (default) refuses reads outside ACCESS_POLICY; 'record' only logs them (migration aid). */
  mode?: 'enforce' | 'record';
}

/**
 * Decorates a GitHostClient for one purpose. Content reads (readFile, checkout, checkoutFiles) are policed and
 * logged; metadata calls (repo lists, teams, PRs, CI status, changed paths) pass through unchanged.
 */
export class AccessLoggingGitHostClient implements GitHostClient {
  readonly key: GitProviderKey;
  readonly checkoutFiles?: GitHostClient['checkoutFiles'];
  readonly changedPaths?: GitHostClient['changedPaths'];
  readonly openPullRequest?: GitHostClient['openPullRequest'];
  readonly mergePullRequest?: GitHostClient['mergePullRequest'];
  readonly getPullRequest?: GitHostClient['getPullRequest'];
  readonly commitStatus?: GitHostClient['commitStatus'];
  private readonly now: () => string;
  private readonly enforce: boolean;

  constructor(private readonly inner: GitHostClient, private readonly o: AccessLoggingOptions) {
    this.key = inner.key;
    this.now = o.now ?? (() => new Date().toISOString());
    this.enforce = (o.mode ?? 'enforce') === 'enforce';
    if (inner.checkoutFiles) {
      const cf = inner.checkoutFiles.bind(inner);
      this.checkoutFiles = async (ctx, repo, ref, match) => {
        const res = await cf(ctx, repo, ref, (p) => match(p) && (!this.enforce || this.allowed(p)));
        await this.o.log.record(ctx.tenantId, res.files.map((f) => this.entry(repo, f.path, res.commit, 'read')));
        return res;
      };
    }
    if (inner.changedPaths) this.changedPaths = inner.changedPaths.bind(inner);
    if (inner.openPullRequest) this.openPullRequest = inner.openPullRequest.bind(inner);
    if (inner.mergePullRequest) this.mergePullRequest = inner.mergePullRequest.bind(inner);
    if (inner.getPullRequest) this.getPullRequest = inner.getPullRequest.bind(inner);
    if (inner.commitStatus) this.commitStatus = inner.commitStatus.bind(inner);
  }

  private classOf(path: string): FileClass {
    return classifyPath(path, this.o.isDependencyFile);
  }

  private allowed(path: string): boolean {
    return isAllowed(this.o.purpose, this.classOf(path));
  }

  private entry(repo: string, path: string, commit: string | null | undefined, outcome: AccessOutcome): AccessLogEntry {
    return { at: this.now(), provider: this.key, repo, path, commit: commit ?? null, purpose: this.o.purpose, fileClass: this.classOf(path), outcome };
  }

  async readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null> {
    if (this.enforce && !this.allowed(path)) {
      await this.o.log.record(ctx.tenantId, [this.entry(repo, path, ref, 'denied')]);
      return null;
    }
    // In 'record' mode an out-of-policy read is still logged with its class ('other'), so it shows in the log.
    const content = await this.inner.readFile(ctx, repo, path, ref);
    await this.o.log.record(ctx.tenantId, [this.entry(repo, path, ref, content === null ? 'missing' : 'read')]);
    return content;
  }

  async checkout(ctx: TenantContext, repo: string, ref: string): Promise<{ path: string; cleanup(): Promise<void> }> {
    if (this.enforce && !isAllowed(this.o.purpose, 'checkout')) {
      await this.o.log.record(ctx.tenantId, [this.entry(repo, '*', ref, 'denied')]);
      throw new AccessDeniedError(this.o.purpose, 'checkout');
    }
    const out = await this.inner.checkout(ctx, repo, ref);
    await this.o.log.record(ctx.tenantId, [this.entry(repo, '*', ref, 'read')]);
    return out;
  }

  listRepos(ctx: TenantContext, connection: GitConnection): Promise<RemoteRepo[]> {
    return this.inner.listRepos(ctx, connection);
  }

  listRepoTeams(ctx: TenantContext, repo: string): ReturnType<GitHostClient['listRepoTeams']> {
    return this.inner.listRepoTeams(ctx, repo);
  }
}
