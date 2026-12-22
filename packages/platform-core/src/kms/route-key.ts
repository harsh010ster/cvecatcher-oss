/**
 * The keyed routing hash of repository names (targets.ref_route).
 *
 *   KMS master key (VC_MASTER_KEY / AWS KMS)  --wraps-->  data key of the reserved scope `platform:repo-route`
 *   that data key, version v                   --HKDF "vc-route|v1"-->  routing key v
 *   routing key v                               --HMAC-SHA256(lower(repo))-->  targets.ref_route, ref_route_version = v
 *
 * The routing key is one per deployment database (not per workspace: webhook routing has to find a repository in every
 * workspace that uses it). It is stored only wrapped, in `tenant_keys` under the reserved scope, exactly like a
 * workspace data key, so a database dump without the master key cannot recompute or confirm a digest. Every process
 * that builds an EnvelopeKms (LocalKms / AwsKms) on its Db gets the routing key the same way: `RepoRouteKey.for(db)`.
 *
 * Rotation: `rotate()` appends a key version. Writers use the newest version; lookups try the newest and the one before
 * it; `rehashRepoRoutes` (inventory) moves rows to the newest version. `rotate()` refuses while rows still carry a
 * version older than the current one, so "current and previous" always covers every row.
 *
 * Versions are re-read from `tenant_keys` on every call (one indexed read; the unwrapped keys are cached by EnvelopeKms),
 * so a rotation by another process is seen at once and lookups never miss rows written with the new version.
 */
import { createHmac, hkdfSync } from 'node:crypto';
import type { TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { dataKeyAccess, envelopeKmsFor, type DataKeyAccess, type EnvelopeKms } from './envelope.js';
import { KmsKeyError } from './errors.js';

/** Reserved key scope (a tenant_keys row that belongs to no workspace) holding the wrapped routing key. */
export const REPO_ROUTE_KEY_SCOPE = 'platform:repo-route' as TenantId;
const ROUTE_INFO = Buffer.from('vc-route|v1', 'utf8');
const NO_SALT = Buffer.alloc(0);
/** Digest length in bytes (HMAC-SHA256). */
export const REPO_ROUTE_DIGEST_BYTES = 32;

/** The normalised form that is hashed: lowercase, exactly as git_repo_route compared `lower(ref)`. */
export function normalizeRouteRef(repo: string): string {
  return repo.toLowerCase();
}

/** HMAC-SHA256(routingKey, lower(repo)). */
export function repoRouteDigest(routingKey: Uint8Array, repo: string): Buffer {
  return createHmac('sha256', routingKey).update(normalizeRouteRef(repo), 'utf8').digest();
}

/** One routing-key version, ready to hash. Synchronous: HMAC only. */
export class RepoRouteHasher {
  constructor(readonly version: number, private readonly key: Buffer) {}

  digest(repo: string): Buffer {
    return repoRouteDigest(this.key, repo);
  }
}

/** Rows still hashed with an older routing-key version (or not keyed at all) block `rotate()`. */
export class RepoRouteRotationError extends Error {
  constructor(readonly pending: number) {
    super(`${pending} repository routes still use an older routing key; run the rehash job before rotating again`);
    this.name = 'RepoRouteRotationError';
  }
}

/** The deployment's routing key, over one EnvelopeKms. */
export class RepoRouteKey {
  private static readonly byKms = new WeakMap<EnvelopeKms, RepoRouteKey>();
  private readonly keys: DataKeyAccess;
  private readonly derived = new Map<number, Promise<Buffer>>();

  constructor(private readonly kms: EnvelopeKms) {
    this.keys = dataKeyAccess(kms);
    this.keys.onKeysChanged((t) => { if (t === null || t === REPO_ROUTE_KEY_SCOPE) this.derived.clear(); });
  }

  /** One RepoRouteKey per EnvelopeKms. */
  static of(kms: EnvelopeKms): RepoRouteKey {
    let k = RepoRouteKey.byKms.get(kms);
    if (!k) {
      k = new RepoRouteKey(kms);
      RepoRouteKey.byKms.set(kms, k);
    }
    return k;
  }

  /** The routing key of the EnvelopeKms registered for `db` (the first one built on it), or null: no KMS configured. */
  static for(db: Db): RepoRouteKey | null {
    const kms = envelopeKmsFor(db);
    return kms ? RepoRouteKey.of(kms) : null;
  }

  /** Key versions in tenant_keys, ascending (fresh read). */
  async versions(): Promise<number[]> {
    return this.keys.versions(REPO_ROUTE_KEY_SCOPE);
  }

  /** The newest version, for writers. `create`: make version 1 when the deployment has no routing key yet. */
  async current(opts: { create: boolean } = { create: true }): Promise<RepoRouteHasher | null> {
    let v = (await this.versions()).at(-1);
    if (v === undefined) {
      if (!opts.create) return null;
      v = (await this.keys.currentVersion(REPO_ROUTE_KEY_SCOPE, true)) ?? undefined;
      if (v === undefined) throw new KmsKeyError('routing key could not be created');
    }
    return this.hasher(v);
  }

  /**
   * Hashers a lookup tries, newest first: the current version and the one before it (rows not rehashed yet). Empty
   * when the deployment has no routing key (nothing can be keyed yet). Never creates a key.
   */
  async lookup(): Promise<RepoRouteHasher[]> {
    const vs = (await this.versions()).slice(-2).reverse();
    return Promise.all(vs.map((v) => this.hasher(v)));
  }

  /** Digests of `repo` under every lookup version, newest first. */
  async lookupDigests(repo: string): Promise<{ version: number; route: Buffer }[]> {
    return (await this.lookup()).map((h) => ({ version: h.version, route: h.digest(repo) }));
  }

  /**
   * Adds a routing-key version. Refuses (RepoRouteRotationError) while `pendingBelow(current)` reports rows that are
   * not on the current version yet: after this rotation lookups would no longer try their version.
   * `pendingBelow` is normally `repoRoutesPending(db)` (git/connection-store.ts).
   */
  async rotate(pendingBelow: (version: number) => Promise<number>): Promise<number> {
    const cur = (await this.versions()).at(-1);
    if (cur !== undefined) {
      const n = await pendingBelow(cur);
      if (n > 0) throw new RepoRouteRotationError(n);
    }
    return this.kms.rotate(REPO_ROUTE_KEY_SCOPE);
  }

  private hasher(version: number): Promise<RepoRouteHasher> {
    let p = this.derived.get(version);
    if (!p) {
      p = this.keys.dataKey(REPO_ROUTE_KEY_SCOPE, version).then((dk) => Buffer.from(hkdfSync('sha256', dk, NO_SALT, ROUTE_INFO, 32)));
      this.derived.set(version, p);
      p.catch(() => this.derived.delete(version));
    }
    return p.then((k) => new RepoRouteHasher(version, k));
  }
}

/** A store's `routeKey` option: a RepoRouteKey, `null` (no keyed routing), or undefined (default: `RepoRouteKey.for(db)`). */
export type RepoRouteKeyOption = RepoRouteKey | null | undefined;

export function resolveRepoRouteKey(db: Db, opt: RepoRouteKeyOption): RepoRouteKey | null {
  if (opt === null) return null;
  return opt ?? RepoRouteKey.for(db);
}
