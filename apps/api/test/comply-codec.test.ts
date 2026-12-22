import { afterEach, describe, expect, it } from 'vitest';
import { verifyAuditJsonl } from '@cvecatcher/comply';
import { ADV_LOG4J, sampleAsset, sampleSbom, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { asRole, finding, NAMESPACE, startWorld, tokenFor, type World } from './helpers.js';

let w: World;
afterEach(() => w?.close());
const sec = () => asRole('security-admin');

describe('comply endpoints', () => {
  it('need no Comply entitlement: a detect-only workspace can download', async () => {
    w = await startWorld({ entitlements: ['detect'] });
    for (const path of ['/v1/comply/vex', '/v1/comply/audit-export']) {
      const r = await w.call('GET', path, { token: sec() });
      expect(r.status, path).toBe(200);
    }
    // Not "not entitled": the remaining answers are about the request itself.
    for (const path of ['/v1/comply/sbom-attestation?targetId=x', '/v1/comply/cra?findingId=x']) {
      const r = await w.call('GET', path, { token: sec() });
      expect(r.json?.error, path).not.toBe('not entitled');
    }
  });

  it('keep RBAC: a role without comply.read / audit.export is refused', async () => {
    w = await startWorld({ entitlements: ['detect'] });
    for (const path of ['/v1/comply/vex', '/v1/comply/audit-export']) {
      expect((await w.call('GET', path, { token: asRole('viewer') })).status, path).toBe(403);
    }
  });

  it('exports deterministic OpenVEX and CycloneDX VEX', async () => {
    w = await startWorld({ entitlements: ['detect', 'comply'] });
    const a = await w.call('GET', '/v1/comply/vex', { token: sec() });
    expect(a.status).toBe(200);
    expect(a.json['@context']).toBe('https://openvex.dev/ns/v0.2.0');
    expect(a.json.author).toBe('Acme');
    expect(a.json.statements.length).toBeGreaterThan(0);
    const b = await w.call('GET', '/v1/comply/vex', { token: sec() });
    expect(b.text).toBe(a.text); // byte-identical for identical input + clock
    const c = await w.call('GET', '/v1/comply/vex?format=cyclonedx', { token: sec() });
    expect(c.headers.get('content-type')).toBe('application/vnd.cyclonedx+json');
    expect(c.json.bomFormat).toBe('CycloneDX');
    expect((await w.call('GET', '/v1/comply/vex?format=spdx', { token: sec() })).status).toBe(400);
  });

  it('builds an SBOM attestation for a target', async () => {
    w = await startWorld({ entitlements: ['detect', 'comply'] });
    const ctx = tenantContext(T);
    await w.targets.upsert(ctx, sampleTarget());
    await w.sboms.put(ctx, sampleSbom([sampleAsset('lodash', '4.17.20')], { sourceRevision: 'a'.repeat(40) }));
    const r = await w.call('GET', '/v1/comply/sbom-attestation?targetId=tgt-payments', { token: sec() });
    expect(r.status).toBe(200);
    expect(r.json._type).toBe('https://in-toto.io/Statement/v1');
    expect(r.json.subject[0].digest).toEqual({ gitCommit: 'a'.repeat(40) });
    expect((await w.call('GET', '/v1/comply/sbom-attestation?targetId=other', { token: sec() })).status).toBe(404);
    expect((await w.call('GET', '/v1/comply/sbom-attestation', { token: sec() })).status).toBe(400);
  });

  it('drafts a CRA report for an actively exploited (KEV) finding', async () => {
    w = await startWorld({ entitlements: ['detect', 'comply'], deps: { craDefaults: { manufacturer: { name: 'Acme GmbH', mainEstablishment: 'DE', contactPoint: 'psirt@acme.example' }, product: { name: 'Acme Pay' } } } });
    const f = finding('log4j', { advisoryId: ADV_LOG4J.id, aliases: ADV_LOG4J.aliases, state: 'AFFECTED', kev: true, tier: 'critical' });
    await w.findings.upsert(tenantContext(T), f);
    const r = await w.call('GET', `/v1/comply/cra?findingId=${encodeURIComponent(f.id)}&awareAt=2026-11-28T10:00:00Z&memberStates=DE,FR`, { token: sec() });
    expect(r.status).toBe(200);
    expect(r.json.required).toBe(true);
    expect(r.json.draft.earlyWarning.dueAt).toBe('2026-11-29T10:00:00.000Z');
    expect(r.json.draft.submission.coordinatorCsirtMemberState).toBe('DE');
    const notKev = await w.call('GET', `/v1/comply/cra?findingId=${encodeURIComponent(w.seeded['payNew']!.id)}`, { token: sec() });
    expect(notKev.json.required).toBe(false);
    expect((await w.call('GET', `/v1/comply/cra?findingId=${encodeURIComponent(f.id)}&awareAt=yesterday`, { token: sec() })).status).toBe(400);
  });

  it('CRA needs manufacturer details from the query or server defaults', async () => {
    w = await startWorld({ entitlements: ['detect', 'comply'] });
    const r = await w.call('GET', `/v1/comply/cra?findingId=${encodeURIComponent(w.seeded['payNew']!.id)}`, { token: sec() });
    expect(r.status).toBe(400);
  });

  it('exports the audit log as verifiable JSONL and records the export', async () => {
    w = await startWorld({ entitlements: ['detect', 'comply'] });
    await w.call('POST', `/v1/findings/${encodeURIComponent(w.seeded['payHuman']!.id)}/assign`, { token: sec() });
    const r = await w.call('GET', '/v1/comply/audit-export', { token: asRole('tenant-admin') });
    expect(r.status).toBe(200);
    expect(r.headers.get('content-type')).toBe('application/x-ndjson');
    expect(r.headers.get('x-audit-chain-ok')).toBe('true');
    const v = verifyAuditJsonl(T, r.text);
    expect(v).toMatchObject({ ok: true, count: 1, headHash: r.headers.get('x-audit-head-hash') });
    expect((await w.audit.list(T)).map((e) => e.action)).toEqual(['finding.assign.requested', 'audit.exported']);
    expect(await w.audit.verify(T)).toEqual({ ok: true });
  });
});

describe('codec server at /codec', () => {
  const b64 = (s: string) => Buffer.from(s).toString('base64');
  const body = { payloads: [{ metadata: { encoding: b64('json/plain') }, data: b64('{"repo":"acme/secret-repo"}') }] };

  it('lets a security-admin encode and decode for the tenant namespace, and audits each use', async () => {
    w = await startWorld();
    const headers = { 'x-namespace': NAMESPACE };
    const enc = await w.call('POST', '/codec/encode', { token: sec(), body, headers });
    expect(enc.status).toBe(200);
    expect(enc.text).not.toContain(b64('{"repo":"acme/secret-repo"}'));
    const dec = await w.call('POST', '/codec/decode', { token: sec(), body: enc.json, headers });
    expect(dec.json).toEqual(body);
    expect((await w.audit.list(T)).map((e) => [e.action, e.subject.id])).toEqual([['codec.encode', NAMESPACE], ['codec.decode', NAMESPACE]]);
  });

  it('denies other roles, other namespaces and bad tokens', async () => {
    w = await startWorld();
    expect((await w.call('POST', '/codec/decode', { token: asRole('tenant-admin'), body, headers: { 'x-namespace': NAMESPACE } })).status).toBe(403);
    expect((await w.call('POST', '/codec/decode', { token: sec(), body, headers: { 'x-namespace': 'vc-t-other' } })).status).toBe(403);
    expect((await w.call('POST', '/codec/decode', { token: 'garbage', body, headers: { 'x-namespace': NAMESPACE } })).status).toBe(403);
    expect(await w.audit.list(T)).toEqual([]);
  });

  it('is disabled when not configured', async () => {
    w = await startWorld({ deps: { codec: undefined } });
    expect((await w.call('POST', '/codec/decode', { token: sec(), body, headers: { 'x-namespace': NAMESPACE } })).status).toBe(404);
  });
});

describe('health, routing and hygiene', () => {
  it('/healthz is unauthenticated; /readyz reports every check', async () => {
    w = await startWorld({ deps: { readinessChecks: { database: async () => true, oidc: async () => false } } });
    expect((await w.call('GET', '/healthz', { token: null })).json).toEqual({ status: 'ok' });
    const r = await w.call('GET', '/readyz', { token: null });
    expect(r.status).toBe(503);
    expect(r.json.checks).toEqual({ database: true, oidc: false, temporal: true });
  });

  it('404/405 and security headers', async () => {
    w = await startWorld();
    expect((await w.call('GET', '/v1/nope')).status).toBe(404);
    expect((await w.call('GET', '/elsewhere')).status).toBe(404);
    const r = await w.call('DELETE', '/v1/entitlements', { token: asRole('tenant-admin') });
    expect(r.status).toBe(405);
    expect(r.headers.get('allow')).toBe('GET, PUT');
    const ok = await w.call('GET', '/v1/me');
    expect(ok.headers.get('cache-control')).toBe('no-store');
    expect(ok.headers.get('x-content-type-options')).toBe('nosniff');
    expect(ok.headers.get('x-request-id')).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('answers CORS preflight only for configured origins', async () => {
    w = await startWorld();
    const ok = await fetch(`${w.base}/v1/findings`, { method: 'OPTIONS', headers: { origin: 'https://dashboard.acme.example' } });
    expect(ok.status).toBe(204);
    expect(ok.headers.get('access-control-allow-origin')).toBe('https://dashboard.acme.example');
    const bad = await fetch(`${w.base}/v1/findings`, { method: 'OPTIONS', headers: { origin: 'https://evil.example' } });
    expect(bad.status).toBe(403);
    expect(bad.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('rejects oversized bodies', async () => {
    w = await startWorld({ deps: { maxBodyBytes: 2048 } });
    const r = await w.call('PUT', '/v1/ownership', { token: asRole('tenant-admin'), raw: 'x'.repeat(5000), headers: { 'content-type': 'application/yaml' } });
    expect(r.status).toBe(413);
  });

  it('never logs tokens, emails or raw paths', async () => {
    w = await startWorld();
    const token = tokenFor({ roles: ['team-owner'], teams: ['payments'], email: 'alice@acme.example' });
    const id = w.seeded['payHuman']!.id;
    await w.call('POST', `/v1/findings/${encodeURIComponent(id)}/verdict`, { token, body: { verdict: 'not_affected', note: 'mail bob@acme.example' } });
    await w.call('GET', '/v1/entitlements', { token });
    await w.call('GET', '/v1/findings', { token: token.slice(0, -4) + 'AAAA' });
    const logs = JSON.stringify(w.logger.lines);
    expect(w.logger.lines.some((l) => l.msg === 'request' && l.fields['route'] === 'POST /v1/findings/:id/verdict' && l.fields['status'] === 202)).toBe(true);
    expect(w.logger.lines.some((l) => l.msg === 'access denied')).toBe(true);
    for (const secret of [token, token.split('.')[2]!, 'alice@acme.example', 'bob@acme.example', id]) expect(logs).not.toContain(secret);
  });

  it('/v1/me describes the caller without personal data', async () => {
    w = await startWorld();
    const r = await w.call('GET', '/v1/me', { token: tokenFor({ roles: ['team-owner'], teams: ['payments'], email: 'alice@acme.example' }) });
    expect(r.json).toEqual({ tenantId: T, roles: ['team-owner'], permissions: ['findings.read', 'findings.write', 'teams.read', 'workspace.read'], teams: ['payments'], findingScope: { kind: 'teams', teamIds: ['payments'] } });
  });

  it('rejects tokens for another tenant when a tenant claim is configured', async () => {
    const { OidcAuthenticator } = await import('../src/auth/principal.js');
    const { JwksClient } = await import('../src/auth/jwt.js');
    const { RecordedHttpClient } = await import('@cvecatcher/platform-core');
    const { InMemoryPersonalRefStore, fixedClock } = await import('@cvecatcher/contracts/fakes');
    const { OIDC, ISSUER, NOW, idpRecordings } = await import('./helpers.js');
    const clock = fixedClock(NOW);
    w = await startWorld({
      deps: {
        authenticator: new OidcAuthenticator({ oidc: { ...OIDC, tenantClaim: 'tenant' }, tenantId: T, keys: new JwksClient({ issuer: ISSUER, http: new RecordedHttpClient(idpRecordings()), clock }), personalRefs: new InMemoryPersonalRefStore(), clock }),
      },
    });
    expect((await w.call('GET', '/v1/me', { token: tokenFor({ extra: { tenant: 't-other' } }) })).status).toBe(403);
    expect((await w.call('GET', '/v1/me', { token: tokenFor({ extra: { tenant: T } }) })).status).toBe(200);
  });
});
