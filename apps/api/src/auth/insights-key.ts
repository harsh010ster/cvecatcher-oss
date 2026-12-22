/**
 * A read-only key for reading the usage insights from a script (GET /v1/admin/insights).
 *
 * VC_INSIGHTS_KEY_SHA256 holds the hex SHA-256 of a random 32-byte key (comma-separated: two hashes while rotating).
 * The key itself is never stored server-side. A request with `Authorization: Bearer vcik_...` is handled here, before
 * any other authenticator sees it:
 *   - wrong, short or malformed key           -> 401 (code insights_key_invalid)
 *   - valid key on GET /v1/admin/insights      -> a principal that can do exactly that (keyScope 'insights.read')
 *   - valid key on any other route            -> 403 (code insights_key_scope), including public and /v1/me
 * The principal is only ever built for the insights route, so a route added later is closed to the key by
 * construction. Every attempt counts against the `insights-key` rate-limit bucket (per client, like sign-in).
 * No hash configured: this authenticator is not installed and `vcik_` tokens go to the inner authenticator (401).
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import type { TenantId } from '@cvecatcher/contracts';
import { HttpError } from '../http.js';
import type { Permission } from '../rbac.js';
import type { Authenticator, Principal } from './principal.js';
import { clientKey, type RateLimiter } from './rate-limit.js';

export const INSIGHTS_KEY_ENV = 'VC_INSIGHTS_KEY_SHA256';
/** Every insights key starts with this, so it is recognised before session/OIDC token parsing. */
export const INSIGHTS_KEY_PREFIX = 'vcik_';
/** The one route the key opens. */
export const INSIGHTS_KEY_ROUTE = { method: 'GET', path: '/v1/admin/insights' } as const;
/** The audit actor of key uses (a component name, never the key). */
export const INSIGHTS_KEY_ACTOR = 'insights-key';
/** 32 random bytes, base64url without padding = 43 characters. */
const KEY_BODY = /^[A-Za-z0-9_-]{43}$/;
const HASH = /^[0-9a-f]{64}$/;
const PERMISSION: Permission = 'coverage.admin';

/**
 * Parses VC_INSIGHTS_KEY_SHA256: empty means no key. Problems name the position only, never the value.
 * At most two hashes (current and next, during rotation).
 */
export function parseInsightsKeyHashes(raw: string | undefined, problems: string[]): string[] {
  const parts = (raw ?? '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  const bad = parts.map((p, i) => (HASH.test(p) ? 0 : i + 1)).filter(Boolean);
  if (bad.length) problems.push(`${INSIGHTS_KEY_ENV} must be one or two comma-separated hex SHA-256 hashes (entry ${bad.join(', ')} invalid)`);
  if (parts.length > 2) problems.push(`${INSIGHTS_KEY_ENV} accepts at most two hashes (current and next, while rotating)`);
  return bad.length ? [] : [...new Set(parts)];
}

/** sha256 hex of a key, as stored in VC_INSIGHTS_KEY_SHA256. */
export function insightsKeyHash(key: string): string {
  return createHash('sha256').update(key, 'utf8').digest('hex');
}

/** True when the key's SHA-256 equals one of the hashes. Constant-time per hash, and every hash is compared. */
export function insightsKeyMatches(key: string, hashes: readonly string[]): boolean {
  const presented = createHash('sha256').update(key, 'utf8').digest();
  let ok = false;
  for (const h of hashes) {
    const expected = Buffer.from(h, 'hex');
    if (expected.length === presented.length && timingSafeEqual(presented, expected)) ok = true;
  }
  return ok;
}

export interface InsightsKeyOptions {
  /** Parsed VC_INSIGHTS_KEY_SHA256. Empty: `inner` is returned unchanged. */
  hashes: readonly string[];
  /** The deployment tenant (the principal's tenant; insights are cross-tenant aggregates). */
  tenantId: TenantId;
  rateLimiter: RateLimiter;
  trustProxy?: boolean;
}

/** A principal that can read insights and nothing else. */
export function insightsKeyPrincipal(tenantId: TenantId): Principal {
  return {
    tenantId,
    roles: [],
    permissions: [PERMISSION],
    teams: [],
    findingScope: { kind: 'teams', teamIds: [] },
    actorRef: async () => INSIGHTS_KEY_ACTOR,
    can: (p) => p === PERMISSION,
    keyScope: 'insights.read',
  };
}

function bearer(req: IncomingMessage): string | null {
  const h = req.headers.authorization;
  if (typeof h !== 'string') return null;
  const m = /^Bearer\s+(\S*)\s*$/i.exec(h.trim());
  return m ? m[1]! : null;
}

function isInsightsRoute(req: IncomingMessage): boolean {
  if ((req.method ?? 'GET') !== INSIGHTS_KEY_ROUTE.method) return false;
  const path = new URL(req.url ?? '/', 'http://api.invalid').pathname;
  return path === INSIGHTS_KEY_ROUTE.path || path === `${INSIGHTS_KEY_ROUTE.path}/`;
}

export function insightsKeyAuthenticator(inner: Authenticator, opts: InsightsKeyOptions): Authenticator {
  const hashes = [...opts.hashes];
  if (!hashes.length) return inner;
  const principal = insightsKeyPrincipal(opts.tenantId);
  return {
    async authenticate(req) {
      const token = bearer(req);
      if (token === null || !token.startsWith(INSIGHTS_KEY_PREFIX)) return inner.authenticate(req);
      opts.rateLimiter.hit('insights-key', clientKey(req, opts.trustProxy ?? false));
      const body = token.slice(INSIGHTS_KEY_PREFIX.length);
      // The shape check only rejects what can never be a key; the hash compare decides (constant-time).
      if (!KEY_BODY.test(body) || !insightsKeyMatches(token, hashes)) throw new HttpError(401, 'invalid insights key', { code: 'insights_key_invalid' });
      if (!isInsightsRoute(req)) throw new HttpError(403, 'the insights key can only read GET /v1/admin/insights', { code: 'insights_key_scope' });
      return principal;
    },
  };
}
