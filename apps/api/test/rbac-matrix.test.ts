import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { PERMISSIONS, ROLE_PERMISSIONS, ROLES, type Role } from '../src/rbac.js';
import { ROUTES } from '../src/server.js';
import { asRole, startWorld, tokenFor, type World } from './helpers.js';

/** The authoritative matrix from the brief / architecture, written out by hand (not derived from rbac.ts). */
const EXPECTED: Record<string, readonly Role[]> = {
  'GET /v1/me': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'GET /v1/findings': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'GET /v1/findings/counts': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'GET /v1/findings/:id': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'POST /v1/findings/:id/verdict': ['team-owner', 'security-admin'],
  'POST /v1/findings/:id/assign': ['team-owner', 'security-admin'],
  'GET /v1/teams': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'GET /v1/teams/:id': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'PUT /v1/teams/:id': ['tenant-admin'],
  'PUT /v1/teams/:id/members/:ref': ['tenant-admin'],
  'GET /v1/assignments/new': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'POST /v1/assignments/seen': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'DELETE /v1/teams/:id/members/:ref': ['tenant-admin'],
  // Due dates per priority (any member reads; owners and admins change).
  'GET /v1/settings/due-policy': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'PUT /v1/settings/due-policy': ['tenant-admin'],
  'GET /v1/ownership': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'PUT /v1/ownership': ['tenant-admin'],
  'GET /v1/entitlements': ['tenant-admin'],
  'PUT /v1/entitlements': ['tenant-admin'],
  'GET /v1/comply/vex': ['security-admin', 'tenant-admin'],
  'GET /v1/comply/sbom-attestation': ['security-admin', 'tenant-admin'],
  'GET /v1/comply/cra': ['security-admin', 'tenant-admin'],
  'GET /v1/comply/audit-export': ['security-admin', 'tenant-admin'],
  'GET /v1/privacy/export': ['tenant-admin'],
  'POST /v1/privacy/erase': ['tenant-admin'],
  'POST /v1/targets/:targetId/uploads': ['tenant-admin'],
  // Wave 13: connections and repos use the tenant-configuration permissions until dedicated ones exist.
  'POST /v1/connections': ['tenant-admin'],
  'POST /v1/connections/callback': ['tenant-admin'],
  'GET /v1/connections': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'DELETE /v1/connections/:id': ['tenant-admin'],
  'GET /v1/connections/:id/repos': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'POST /v1/repos': ['tenant-admin'],
  'POST /v1/repos/url': ['tenant-admin'],
  'POST /v1/repos/upload': ['tenant-admin'],
  'GET /v1/repos': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'GET /v1/scan-progress': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'PUT /v1/repos/:id': ['tenant-admin'],
  'DELETE /v1/repos/:id': ['tenant-admin'],
  'POST /v1/findings/:id/suppress': ['team-owner', 'security-admin'],
  'DELETE /v1/findings/:id/suppress': ['team-owner', 'security-admin'],
  'POST /v1/findings/:id/assignment': ['team-owner', 'security-admin'],
  'GET /v1/findings/:id/history': ['viewer', 'team-owner', 'security-admin', 'tenant-admin'],
  'POST /v1/triage/suppress': ['team-owner', 'security-admin'],
  'POST /v1/triage/unsuppress': ['team-owner', 'security-admin'],
  'POST /v1/triage/assign': ['team-owner', 'security-admin'],
  'POST /codec/encode': ['security-admin'],
  'POST /codec/decode': ['security-admin'],
  // Last: deletes the team the other cells use.
  'DELETE /v1/teams/:id': ['tenant-admin'],
};

const YAML = 'teams:\n  payments: { slack: "#payments-sec" }\nrules:\n  - match: { repo: "acme/payments*" }\n    team: payments\n';

interface Cell {
  method: string;
  path: string;
  body?: unknown;
  headers?: Record<string, string>;
}

function requestFor(key: string, w: World, ref: string): Cell {
  const [method, pattern] = key.split(' ') as [string, string];
  const fid = encodeURIComponent(w.seeded['payHuman']!.id);
  const path = pattern.replace('/findings/:id', `/findings/${fid}`).replace('/teams/:id', '/teams/payments').replace(':ref', ref);
  switch (key) {
    case 'POST /v1/findings/:id/verdict':
      return { method, path, body: { verdict: 'affected' } };
    case 'POST /v1/findings/:id/assign':
      return { method, path, body: {} };
    case 'PUT /v1/teams/:id':
      return { method, path, body: { name: 'Payments', channels: { slack: '#payments-sec' } } };
    case 'PUT /v1/settings/due-policy':
      return { method, path, body: { exploited: 3, critical: 10, high: 30, medium: 90, low: null } };
    case 'PUT /v1/ownership':
      return { method, path, body: { yaml: YAML } };
    case 'PUT /v1/entitlements':
      return { method, path, body: { entitlements: [{ product: 'detect' }, { product: 'comply' }] } };
    case 'GET /v1/comply/sbom-attestation':
      return { method, path: `${path}?targetId=tgt-payments` };
    case 'GET /v1/comply/cra':
      return { method, path: `${path}?findingId=${fid}&manufacturerName=Acme&mainEstablishment=DE&contactPoint=psirt@acme.example&productName=Pay&memberStates=DE` };
    case 'GET /v1/privacy/export':
      return { method, path: `${path}?ref=${ref}` };
    case 'POST /v1/privacy/erase':
      return { method, path, body: { ref } };
    case 'POST /codec/encode':
    case 'POST /codec/decode':
      return { method, path, body: { payloads: [] }, headers: { 'x-namespace': 'vc-t-acme' } };
    default:
      return { method, path };
  }
}

describe('RBAC matrix', () => {
  it('every route is in the expected matrix and declares a known permission', () => {
    const declared = ROUTES.map((r) => `${r.method} ${r.path}`).sort();
    expect(declared).toEqual(Object.keys(EXPECTED).filter((k) => !k.includes('/codec/')).sort());
    for (const r of ROUTES) {
      expect(PERMISSIONS).toContain(r.permission);
      const allowed = ROLES.filter((role) => ROLE_PERMISSIONS[role].includes(r.permission));
      expect(allowed, `${r.method} ${r.path}`).toEqual(EXPECTED[`${r.method} ${r.path}`]);
    }
  });

  for (const role of ROLES) {
    describe(role, () => {
      let w: World;
      let ref: string;
      beforeAll(async () => {
        w = await startWorld({ entitlements: ['detect', 'comply'] });
        ref = await w.personalRefs.ref(T, 'github', 'octocat');
      });
      afterAll(() => w.close());

      for (const key of Object.keys(EXPECTED)) {
        const allowed = EXPECTED[key]!.includes(role);
        it(`${allowed ? 'allows' : 'denies'} ${key}`, async () => {
          const cell = requestFor(key, w, ref);
          const auditBefore = (await w.audit.list(T)).length;
          const r = await w.call(cell.method, cell.path, { token: asRole(role, ['payments']), body: cell.body, ...(cell.headers ? { headers: cell.headers } : {}) });
          if (allowed) {
            expect([401, 403], `${key} -> ${r.status} ${r.text}`).not.toContain(r.status);
            // Wave 13 routes answer 503 "<thing> not configured" when the deployment lacks their store: access was granted.
            if (!(r.status === 503 && /not.configured/i.test(r.text))) expect(r.status, `${key} -> ${r.text}`).toBeLessThan(500);
            if (cell.method !== 'GET' && r.status < 300 && !key.startsWith('POST /codec')) {
              expect((await w.audit.list(T)).length, 'mutations are audited').toBeGreaterThan(auditBefore);
            }
          } else {
            expect(r.status, `${key} -> ${r.text}`).toBe(403);
            expect((await w.audit.list(T)).length, 'denied calls change nothing').toBe(auditBefore);
          }
        });
      }
    });
  }

  describe('unauthenticated', () => {
    let w: World;
    beforeAll(async () => {
      w = await startWorld({ entitlements: ['detect', 'comply'] });
    });
    afterAll(() => w.close());

    for (const key of Object.keys(EXPECTED)) {
      it(`rejects ${key} without a token`, async () => {
        const cell = requestFor(key, w, 'pr_1');
        const r = await w.call(cell.method, cell.path, { token: null, body: cell.body, ...(cell.headers ? { headers: cell.headers } : {}) });
        expect(r.status).toBe(key.startsWith('POST /codec') ? 403 : 401);
      });
    }

    it('rejects an invalid token with 401 and a reason, never echoing the token', async () => {
      const bad = tokenFor({ roles: ['tenant-admin'] }).replace(/\.[^.]+$/, '.AAAA');
      const r = await w.call('GET', '/v1/entitlements', { token: bad });
      expect(r.status).toBe(401);
      expect(r.json).toEqual({ error: 'invalid token', details: { reason: 'invalid token signature' } });
      expect(r.text).not.toContain(bad);
    });

    it('a principal without any cvecatcher role gets 403 everywhere', async () => {
      const r = await w.call('GET', '/v1/findings', { token: tokenFor({ roles: ['employee'] }) });
      expect(r.status).toBe(403);
    });
  });
});
