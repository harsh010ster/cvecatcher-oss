import { randomBytes } from 'node:crypto';
import { GIT_PROVIDERS, type GitConnection, type GitConnectionStore, type GitProviderKey, type TenantContext, type TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { resolveRepoRouteKey, type RepoRouteKeyOption } from '../kms/route-key.js';

type Row = { tenant_id: string; id: string; provider: string; host: string; auth: string; account: string; secret_ref: string; created_at: Date | string; created_by: string };

const AUTHS = ['app', 'oauth', 'token', 'deploy-key'] as const;
const COLS = 'tenant_id, id, provider, host, auth, account, secret_ref, created_at, created_by';

/**
 * Stored form of a connection host: '' for the provider's public cloud, else lowercase origin + path without a trailing
 * slash. The same normalisation is applied on create and on routeByAccount, so lookups match exactly.
 */
export function storedHost(host: string | undefined): string {
  if (!host) return '';
  let u: URL;
  try {
    u = new URL(host);
  } catch {
    throw new Error('connection host must be an absolute URL');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'ssh:' && u.protocol !== 'http:') throw new Error('connection host must be https or ssh');
  if (u.username || u.password || u.search || u.hash) throw new Error('connection host must not carry credentials, a query or a fragment');
  return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, '')}`.toLowerCase();
}

// ---------------------------------------------------------------- person-scoped connections

/**
 * Providers whose OAuth / personal-token connection is scoped to a PERSON ("every repo I can read"), not to an
 * organisation or installation: GitLab, Gitea and Bitbucket. Azure DevOps OAuth/PAT stays organisation-scoped and GitHub
 * uses App installations, so both keep routing webhooks by account.
 */
export const PERSONAL_CONNECTION_PROVIDERS: readonly GitProviderKey[] = ['gitlab', 'gitea', 'bitbucket'];

/** Account of a person-scoped connection: `user:<provider user id>`. The prefix can never collide with a namespace or workspace. */
export const PERSONAL_ACCOUNT_PREFIX = 'user:';

/** Account value the WP-98 exchanger wrote before WP-101 ("every repo I can read", no user id known). */
export const LEGACY_PERSONAL_ACCOUNT = '*';

export function personalAccount(providerUserId: string): string {
  const id = providerUserId.trim();
  if (!id || id.length > 200 || /\s/.test(id)) throw new Error('provider user id is malformed');
  return `${PERSONAL_ACCOUNT_PREFIX}${id}`;
}

/**
 * True for a connection whose account is a person (stored per user). Such connections are not unique per host across
 * workspaces, and their webhooks are routed by repository (routeByRepository), never by account.
 */
export function isPersonalConnection(c: Pick<GitConnection, 'provider' | 'auth' | 'account'>): boolean {
  if (!PERSONAL_CONNECTION_PROVIDERS.includes(c.provider) || (c.auth !== 'oauth' && c.auth !== 'token')) return false;
  return c.account === LEGACY_PERSONAL_ACCOUNT || c.account.startsWith(PERSONAL_ACCOUNT_PREFIX);
}

/**
 * Grants vc_git_router read access to the key columns of `targets` (inventory) for git_repo_route, plus the lookup
 * index. platform_core_0800 applies it when `targets` already exists; on a fresh database call ensureRepoRouteAccess
 * once after migrate() (idempotent).
 */
export const REPO_ROUTE_ACCESS_SQL = `DO $$ BEGIN
  IF to_regclass('public.targets') IS NOT NULL THEN
    GRANT SELECT (tenant_id, id, kind, provider, host, active) ON public.targets TO vc_git_router;
    -- WP-119: the plaintext ref exists only until the drop migration; ref_route replaces it (keyed HMAC of
    -- lower(ref), its routing-key version in ref_route_version).
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'targets' AND column_name = 'ref') THEN
      GRANT SELECT (ref) ON public.targets TO vc_git_router;
      CREATE INDEX IF NOT EXISTS targets_repo_route_idx ON public.targets (lower(ref)) WHERE kind = 'repo' AND active;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'targets' AND column_name = 'ref_route') THEN
      GRANT SELECT (ref_route) ON public.targets TO vc_git_router;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'targets' AND column_name = 'ref_route_version') THEN
      GRANT SELECT (ref_route_version) ON public.targets TO vc_git_router;
    END IF;
  END IF;
END $$`;

/** Returns false when `targets` does not exist yet (the inventory migrations have not run). */
export async function ensureRepoRouteAccess(db: Db): Promise<boolean> {
  return db.admin(async (sql) => {
    const r = await sql.query<{ t: string | null }>(`SELECT to_regclass('public.targets')::text AS t`);
    if (!r.rows[0]?.t) return false;
    await sql.query(REPO_ROUTE_ACCESS_SQL);
    return true;
  });
}

/**
 * Repo targets of every workspace whose route is not keyed with routing-key version `version` or newer
 * (`null`: not keyed at all, i.e. the old sha256 or no route). A count only, through the SECURITY DEFINER
 * git_repo_route_pending. The gate for RepoRouteKey.rotate and for inventory_0990_drop_plaintext.
 */
export async function repoRoutesPending(db: Db, version: number | null): Promise<number> {
  const r = await db.withPublic((sql) => sql.query<{ n: string | number }>(`SELECT git_repo_route_pending($1::int) AS n`, [version]));
  return Number(r.rows[0]?.n ?? 0);
}

const UNDEFINED_FUNCTION = '42883';
const legacyGone = new WeakSet<Db>();

/** One repo target of some workspace, as git_repo_route returns it: ids only. */
export interface RepoRoute {
  tenantId: TenantId;
  targetId: string;
}

function toConnection(r: Row): GitConnection {
  return {
    id: r.id, tenantId: r.tenant_id as TenantId, provider: r.provider as GitProviderKey, ...(r.host ? { host: r.host } : {}),
    auth: r.auth as GitConnection['auth'], account: r.account, secretRef: r.secret_ref,
    createdAt: new Date(r.created_at).toISOString(), createdBy: r.created_by,
  };
}

/** GitConnectionStore on Postgres (git_connections, RLS by tenant). Never reads or writes the credential itself. */
export interface GitConnectionStoreOptions {
  /**
   * WP-121 routing key for routeByRepository. Default: the RepoRouteKey of the EnvelopeKms built on the same Db (every
   * app that configures a KMS), looked up at call time; `null`: keyed routing off (only the legacy function is asked).
   */
  routeKey?: RepoRouteKeyOption;
}

export class PgGitConnectionStore implements GitConnectionStore {
  constructor(private readonly db: Db, private readonly opts: GitConnectionStoreOptions = {}) {}

  async create(ctx: TenantContext, c: Omit<GitConnection, 'id' | 'createdAt' | 'tenantId'>, now: string): Promise<GitConnection> {
    if (!GIT_PROVIDERS.includes(c.provider)) throw new Error('unknown git provider');
    if (!(AUTHS as readonly string[]).includes(c.auth)) throw new Error('unknown connection auth');
    if (!c.account || !c.secretRef || !c.createdBy) throw new Error('account, secretRef and createdBy are required');
    const id = `gc_${randomBytes(16).toString('base64url')}`;
    const res = await this.db.withTenant(ctx.tenantId, (sql) => sql.query<Row>(
      `INSERT INTO git_connections (${COLS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING ${COLS}`,
      [ctx.tenantId, id, c.provider, storedHost(c.host), c.auth, c.account, c.secretRef, now, c.createdBy],
    ));
    ctx.logger.info('git connection created', { provider: c.provider, auth: c.auth, connection_id: id });
    return toConnection(res.rows[0]!);
  }

  /** Sorted by creation time, then id. */
  async list(ctx: TenantContext): Promise<GitConnection[]> {
    const res = await this.db.withTenant(ctx.tenantId, (sql) => sql.query<Row>(`SELECT ${COLS} FROM git_connections ORDER BY created_at, id`));
    return res.rows.map(toConnection);
  }

  async get(ctx: TenantContext, id: string): Promise<GitConnection | null> {
    const res = await this.db.withTenant(ctx.tenantId, (sql) => sql.query<Row>(`SELECT ${COLS} FROM git_connections WHERE id = $1`, [id]));
    return res.rows[0] ? toConnection(res.rows[0]) : null;
  }

  /** Removes the row only; deleting the credential (SecretStore.delete(secretRef)) is the caller's job. Idempotent. */
  async remove(ctx: TenantContext, id: string): Promise<void> {
    await this.db.withTenant(ctx.tenantId, (sql) => sql.query(`DELETE FROM git_connections WHERE id = $1`, [id]));
    ctx.logger.info('git connection removed', { connection_id: id });
  }

  /** Cross-tenant by design (webhook routing), through the SECURITY DEFINER function: ids only, null when ambiguous. */
  async routeByAccount(provider: GitProviderKey, account: string, host?: string): Promise<{ tenantId: TenantId; connectionId: string } | null> {
    if (!GIT_PROVIDERS.includes(provider) || !account) return null;
    let h: string;
    try {
      h = storedHost(host);
    } catch {
      return null;
    }
    const res = await this.db.withPublic((sql) => sql.query<{ tenant_id: string; connection_id: string }>(
      `SELECT tenant_id, connection_id FROM git_connection_route($1, $2, $3)`, [provider, account, h],
    ));
    const r = res.rows[0];
    return r ? { tenantId: r.tenant_id as TenantId, connectionId: r.connection_id } : null;
  }

  /**
   * WP-101 (TODO(contract-change): GitConnectionStore.routeByRepository). Webhook routing for person-scoped
   * connections: every active repo target, in any workspace, with this provider, host (absent = public cloud) and repo
   * full name (case-insensitive). Cross-tenant by design, through the SECURITY DEFINER git_repo_route: ids only. The
   * caller must still verify the delivery with each workspace's own secret before acting for it.
   */
  async routeByRepository(provider: GitProviderKey, repo: string, host?: string): Promise<RepoRoute[]> {
    if (!GIT_PROVIDERS.includes(provider) || !repo || repo.length > 512) return [];
    let h: string;
    try {
      h = storedHost(host);
    } catch {
      return [];
    }
    // Keyed digests (current and previous routing-key version); the database never sees the repository name.
    const key = resolveRepoRouteKey(this.db, this.opts.routeKey);
    const digests = key ? await key.lookupDigests(repo) : [];
    const found = new Map<string, RepoRoute>();
    const add = (rows: { tenant_id: string; target_id: string }[]) => {
      for (const r of rows) found.set(`${r.tenant_id}\u0000${r.target_id}`, { tenantId: r.tenant_id as TenantId, targetId: r.target_id });
    };
    if (digests.length > 0) {
      add((await this.db.withPublic((sql) => sql.query<{ tenant_id: string; target_id: string }>(
        // Hex text array: bytea[] parameters serialise differently in pg and PGlite.
        `SELECT tenant_id, target_id FROM git_repo_route_hashed($1, $2, ARRAY(SELECT decode(x, 'hex') FROM unnest($3::text[]) x))`,
        [provider, h, digests.map((d) => d.route.toString('hex'))],
      ))).rows);
    }
    // Rows the rehash job has not reached yet (old sha256 digest or plaintext ref), until the drop migration removes
    // git_repo_route.
    if (!legacyGone.has(this.db)) {
      try {
        add((await this.db.withPublic((sql) => sql.query<{ tenant_id: string; target_id: string }>(
          `SELECT tenant_id, target_id FROM git_repo_route($1, $2, $3)`, [provider, h, repo],
        ))).rows);
      } catch (e) {
        if ((e as { code?: unknown }).code !== UNDEFINED_FUNCTION) throw e;
        legacyGone.add(this.db);
      }
    }
    return [...found.values()].sort((a, b) => cmp(a.tenantId, b.tenantId) || cmp(a.targetId, b.targetId)).slice(0, 1000);
  }
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
