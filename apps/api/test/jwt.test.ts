import { describe, expect, it } from 'vitest';
import { generateKeyPairSync, sign } from 'node:crypto';
import { fixedClock } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { JwksClient, TokenError, verifyJwt } from '../src/auth/jwt.js';
import { buildPrincipal, rolesFromClaims, teamsFromClaims } from '../src/auth/principal.js';
import { parseApiConfig } from '../src/config.js';
import { InMemoryPersonalRefStore } from '@cvecatcher/contracts/fakes';
import { AUDIENCE, idpRecordings, ISSUER, NOW, OIDC, OTHER_KEY, PUBLIC_JWK, signJwt, tokenFor } from './helpers.js';

const clock = fixedClock(NOW);
const nowSec = Math.floor(Date.parse(NOW) / 1000);
const opts = { issuer: ISSUER, audience: [AUDIENCE], clock };
const jwks = (rec = idpRecordings()) => {
  const http = new RecordedHttpClient(rec);
  return { http, keys: new JwksClient({ issuer: ISSUER, http, clock }) };
};
const reason = async (p: Promise<unknown>) => {
  try {
    await p;
    return 'ok';
  } catch (e) {
    return e instanceof TokenError ? e.reason : `unexpected ${String(e)}`;
  }
};
const claims = (over: Record<string, unknown> = {}) => ({ iss: ISSUER, aud: AUDIENCE, sub: 'u1', iat: nowSec, exp: nowSec + 60, ...over });

describe('verifyJwt', () => {
  it('accepts a valid RS256 token, discovering the JWKS through OIDC discovery', async () => {
    const { http, keys } = jwks();
    const c = await verifyJwt(tokenFor({ roles: ['viewer'] }), keys, opts);
    expect(c.sub).toBe('user-123');
    expect(http.requests).toEqual([`GET ${ISSUER}/.well-known/openid-configuration`, `GET ${ISSUER}/protocol/openid-connect/certs`]);
    await verifyJwt(tokenFor(), keys, opts);
    expect(http.requests).toHaveLength(2); // cached
  });

  it.each([
    ['wrong issuer', signJwt(claims({ iss: 'https://evil.example' })), 'unexpected token issuer'],
    ['wrong audience', signJwt(claims({ aud: 'other' })), 'unexpected token audience'],
    ['expired', signJwt(claims({ exp: nowSec - 120 })), 'token expired'],
    ['no exp', signJwt(claims({ exp: undefined })), 'token has no expiry'],
    ['not yet valid', signJwt(claims({ nbf: nowSec + 600 })), 'token not yet valid'],
    ['issued in the future', signJwt(claims({ iat: nowSec + 600 })), 'token issued in the future'],
    ['no subject', signJwt(claims({ sub: '' })), 'token has no subject'],
    ['signed by another key', signJwt(claims(), { key: OTHER_KEY }), 'invalid token signature'],
    ['unknown kid', signJwt(claims(), { kid: 'nope' }), 'no matching signing key'],
    ['malformed', 'abc.def', 'malformed token'],
  ])('rejects %s', async (_n, token, why) => {
    expect(await reason(verifyJwt(token, jwks().keys, opts))).toBe(why);
  });

  it('rejects alg=none and HMAC tokens (no algorithm confusion)', async () => {
    const none = `${Buffer.from(JSON.stringify({ alg: 'none', kid: 'k1' })).toString('base64url')}.${Buffer.from(JSON.stringify(claims())).toString('base64url')}.`;
    expect(await reason(verifyJwt(none, jwks().keys, opts))).toBe('unsupported token algorithm');
    expect(await reason(verifyJwt(signJwt(claims(), { alg: 'HS256' }), jwks().keys, opts))).toBe('unsupported token algorithm');
  });

  it('rejects a tampered payload', async () => {
    const [h, , s] = signJwt(claims()).split('.');
    const forged = `${h}.${Buffer.from(JSON.stringify(claims({ roles: ['tenant-admin'] }))).toString('base64url')}.${s}`;
    expect(await reason(verifyJwt(forged, jwks().keys, opts))).toBe('invalid token signature');
  });

  it('ignores symmetric keys published in a JWKS', async () => {
    const { keys } = jwks(idpRecordings({ keys: [{ kty: 'oct', k: 'c2VjcmV0', kid: 'k1' }] }));
    expect(await reason(verifyJwt(signJwt(claims()), keys, opts))).toBe('no matching signing key');
  });

  it('refetches the JWKS on an unknown kid (key rotation), at most once per interval', async () => {
    const rotated = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rec = idpRecordings();
    const http = new RecordedHttpClient(rec);
    const c = fixedClock(NOW);
    const keys = new JwksClient({ issuer: ISSUER, http, clock: c, minRefreshIntervalMs: 30_000 });
    await verifyJwt(signJwt(claims()), keys, { ...opts, clock: c });
    rec[`GET ${ISSUER}/protocol/openid-connect/certs`] = { body: { keys: [PUBLIC_JWK, { ...rotated.publicKey.export({ format: 'jwk' }), kid: 'k2', alg: 'RS256' }] } };
    const t2 = signJwt(claims(), { key: rotated.privateKey, kid: 'k2' });
    expect(await reason(verifyJwt(t2, keys, { ...opts, clock: c }))).toBe('no matching signing key'); // within the refresh interval
    c.set('2026-11-28T12:01:00.000Z');
    expect(await reason(verifyJwt(t2, keys, { ...opts, clock: c }))).toBe('ok');
  });

  it('supports ES256 and EdDSA keys', async () => {
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const ed = generateKeyPairSync('ed25519');
    const keys = new JwksClient({
      issuer: ISSUER,
      jwksUrl: 'https://idp.example.com/jwks',
      clock,
      http: new RecordedHttpClient({ 'GET https://idp.example.com/jwks': { body: { keys: [{ ...ec.publicKey.export({ format: 'jwk' }), kid: 'ec' }, { ...ed.publicKey.export({ format: 'jwk' }), kid: 'ed' }] } } }),
    });
    const mk = (alg: string, kid: string, signer: (d: Buffer) => Buffer) => {
      const input = `${Buffer.from(JSON.stringify({ alg, kid })).toString('base64url')}.${Buffer.from(JSON.stringify(claims())).toString('base64url')}`;
      return `${input}.${signer(Buffer.from(input)).toString('base64url')}`;
    };
    const es = mk('ES256', 'ec', (d) => sign('sha256', d, { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }));
    const eddsa = mk('EdDSA', 'ed', (d) => sign(null, d, ed.privateKey));
    expect(await reason(verifyJwt(es, keys, opts))).toBe('ok');
    expect(await reason(verifyJwt(eddsa, keys, opts))).toBe('ok');
    // An RSA alg header against an EC key is refused.
    expect(await reason(verifyJwt(mk('RS256', 'ec', (d) => sign('sha256', d, ec.privateKey)), keys, opts))).toBe('invalid token signature');
  });

  it('refuses non-https JWKS URLs', () => {
    expect(() => new JwksClient({ issuer: ISSUER, jwksUrl: 'http://idp.example.com/jwks', http: new RecordedHttpClient({}) })).toThrow(TokenError);
  });
});

describe('claims -> principal', () => {
  it('maps roles (including a role map and nested claims) and normalises team ids', () => {
    const c = { sub: 's', realm_access: { roles: ['vc-admins', 'viewer', 'unrelated'] }, groups: ['@acme/Payments', 'platform', 'bad id!'] };
    expect(rolesFromClaims(c, { rolesClaim: 'realm_access.roles', roleMap: { 'vc-admins': ['tenant-admin', 'security-admin'] } })).toEqual(['security-admin', 'tenant-admin', 'viewer']);
    expect(teamsFromClaims(c, 'groups')).toEqual(['payments', 'platform']);
  });

  it('team-owners are scoped to their teams; viewers and admins are tenant-wide', async () => {
    const refs = new InMemoryPersonalRefStore();
    const owner = buildPrincipal('t', { sub: 'a', roles: ['team-owner'], teams: ['payments'] }, OIDC, refs);
    expect(owner.findingScope).toEqual({ kind: 'teams', teamIds: ['payments'] });
    expect(buildPrincipal('t', { sub: 'a', roles: ['viewer'] }, OIDC, refs).findingScope).toEqual({ kind: 'tenant' });
    expect(buildPrincipal('t', { sub: 'a', roles: ['nonsense'] }, OIDC, refs).permissions).toEqual([]);
  });

  it('pseudonymises the subject lazily and idempotently', async () => {
    const refs = new InMemoryPersonalRefStore();
    const p = buildPrincipal('t', { sub: 'a', email: 'alice@acme.example' }, OIDC, refs);
    const r1 = await p.actorRef();
    expect(r1).toMatch(/^pr_/);
    expect(await buildPrincipal('t', { sub: 'b', email: 'alice@acme.example' }, OIDC, refs).actorRef()).toBe(r1);
    expect(await refs.resolve('t', r1)).toBe('alice@acme.example');
  });
});

describe('parseApiConfig', () => {
  it('parses OIDC settings', () => {
    const c = parseApiConfig({ VC_OIDC_ISSUER: ISSUER, VC_OIDC_AUDIENCE: 'a, b', VC_OIDC_ROLE_MAP: '{"admins":"tenant-admin"}', VC_API_CORS_ORIGINS: 'https://x.example' });
    expect(c.oidc).toMatchObject({ issuer: ISSUER, audience: ['a', 'b'], roleMap: { admins: ['tenant-admin'] }, rolesClaim: 'roles', teamsClaim: 'teams' });
    expect(c.corsOrigins).toEqual(['https://x.example']);
  });
  it('reports every problem at once', () => {
    expect(() => parseApiConfig({ VC_OIDC_ISSUER: 'http://idp.example.com', VC_OIDC_ROLE_MAP: '{"x":"root"}' })).toThrow(/VC_OIDC_ISSUER must be an https URL[\s\S]*VC_OIDC_AUDIENCE[\s\S]*VC_OIDC_ROLE_MAP/);
  });
});
