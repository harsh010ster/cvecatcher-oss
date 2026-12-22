/**
 * WP-141 (WP-139 follow-up 7): while Comply is off, the SBOM exports (/v1/sbom/*) and the report export answer 404
 * feature_disabled like every other hidden feature; switched on for one workspace they are served to it again.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startFlagsWorld, type FlagsWorld } from './flags-world.js';
import { featureGates } from '../src/routes/flags.js';

let w: FlagsWorld;
beforeAll(async () => { w = await startFlagsWorld(); }, 60_000);
afterAll(async () => { await w?.close(); });

const EXPORTS = ['/v1/sbom/repos/repo-0000000000a1', '/v1/sbom/repos/repo-0000000000a1/cra', '/v1/sbom/bundle', '/v1/reports/export'];

describe('export gates', () => {
  it('every SBOM route is covered by the prefix gate, and the report export by its own', () => {
    const sbomRoutes = w.api.router.list().filter((r) => r.path.startsWith('/v1/sbom/'));
    expect(sbomRoutes.length).toBeGreaterThanOrEqual(3);
    const gates = featureGates().map((g) => `${g.method} ${g.path}`);
    expect(gates).toContain('GET /v1/sbom/*');
    expect(gates).toContain('GET /v1/reports/export');
  });

  it('404 feature_disabled while comply is off; served once it is on for the workspace', async () => {
    const s = await w.signIn('github');
    for (const path of EXPORTS) {
      const r = await w.call('GET', path, { cookie: s.cookie });
      expect(r.status, `${path}: ${r.text}`).toBe(404);
      expect(r.json.details).toEqual({ code: 'feature_disabled', flag: 'comply' });
    }
    // Other reports stay available.
    expect((await w.call('GET', '/v1/reports/summary', { cookie: s.cookie })).json?.details?.code).not.toBe('feature_disabled');
    const on = await w.call('PUT', `/v1/admin/flags/comply/workspaces/${s.tenantId}`, { operator: 'admin', body: { enabled: true } });
    expect(on.status, on.text).toBe(200);
    for (const path of EXPORTS) {
      expect((await w.call('GET', path, { cookie: s.cookie })).json?.details?.code, path).not.toBe('feature_disabled');
    }
  });
});
