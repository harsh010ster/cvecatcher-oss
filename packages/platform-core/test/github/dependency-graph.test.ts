import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { fixedClock, RecordingLogger, tenantContext } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '../../src/runtime/http.js';
import { GitHubDependencyGraphClient, isSbomAssetName } from '../../src/github/dependency-graph.js';

const recordings = JSON.parse(readFileSync(new URL('./dependency-graph.recordings.json', import.meta.url), 'utf8')) as Record<string, { status?: number; body: string | object; headers?: Record<string, string> }>;
delete (recordings as Record<string, unknown>)['_note'];
const TOKEN = 'ghs_' + 'b'.repeat(36);

/** RecordedHttpClient plus the headers each request carried. */
class SpyHttp implements HttpClient {
  readonly inner = new RecordedHttpClient(recordings);
  readonly sent: { url: string; headers: Record<string, string> }[] = [];
  request(req: Parameters<HttpClient['request']>[0]) {
    this.sent.push({ url: req.url, headers: req.headers ?? {} });
    return this.inner.request(req);
  }
}

function setup(over: { maxSbomBytes?: number } = {}) {
  const http = new SpyHttp();
  const logger = new RecordingLogger();
  const ctx = { ...tenantContext('t1'), logger };
  const client = new GitHubDependencyGraphClient({ http, auth: { installationToken: async () => TOKEN }, clock: fixedClock('2026-12-02T00:00:00.000Z'), ...over });
  return { http, logger, client, ctx };
}

describe('GitHub dependency-graph SBOM export', () => {
  it('returns the SPDX document with the installation token', async () => {
    const { client, ctx, http } = setup();
    const r = await client.exportSbom(ctx, 'octo/hello');
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    const doc = JSON.parse(r.spdx) as { spdxVersion: string; packages: unknown[] };
    expect(doc.spdxVersion).toBe('SPDX-2.3');
    expect(doc.packages).toHaveLength(4);
    expect(http.sent[0]!.headers['authorization']).toBe(`token ${TOKEN}`);
  });

  it('reports 404 (graph disabled / not visible) and 403 (no access) as unavailable, not as errors', async () => {
    const { client, ctx } = setup();
    expect(await client.exportSbom(ctx, 'octo/disabled')).toEqual({ status: 'unavailable', httpStatus: 404, reason: 'not-found' });
    expect(await client.exportSbom(ctx, 'octo/forbidden')).toEqual({ status: 'unavailable', httpStatus: 403, reason: 'dependency-graph-disabled-or-no-access' });
  });

  it('refuses an oversized export and invalid repository names', async () => {
    const { client, ctx } = setup({ maxSbomBytes: 100 });
    expect(await client.exportSbom(ctx, 'octo/hello')).toMatchObject({ status: 'unavailable', reason: 'too-large' });
    await expect(client.exportSbom(ctx, '../etc/passwd')).rejects.toThrow('invalid repository name');
    await expect(client.exportSbom(ctx, 'octo/..')).rejects.toThrow('invalid repository name');
  });

  it('never logs the token', async () => {
    const { client, ctx, logger } = setup();
    await client.exportSbom(ctx, 'octo/hello');
    expect(JSON.stringify(logger.lines)).not.toContain(TOKEN);
  });
});

describe('release SBOM assets', () => {
  it('lists SBOM assets of published releases only, newest first', async () => {
    const { client, ctx } = setup();
    const assets = await client.listReleaseSbomAssets(ctx, 'octo/hello');
    expect(assets).toEqual([
      { releaseTag: 'v1.2.0', assetId: 102, name: 'hello-1.2.0.spdx.json', size: 812 },
      { releaseTag: 'v1.2.0', assetId: 103, name: 'hello_1.2.0_sbom.cdx.json', size: 905 },
      { releaseTag: 'v1.1.0', assetId: 91, name: 'bom.json', size: 99999999999 },
    ]);
  });

  it('follows the storage redirect without the token, refuses http redirects and oversized assets', async () => {
    const { client, ctx, http } = setup();
    const r = await client.downloadReleaseAsset(ctx, 'octo/hello', { assetId: 103, size: 905 });
    expect(r.status).toBe('ok');
    if (r.status === 'ok') expect(JSON.parse(new TextDecoder().decode(r.content)).bomFormat).toBe('CycloneDX');
    const redirect = http.sent.find((s) => s.url.startsWith('https://objects.githubusercontent.com/'))!;
    expect(redirect.headers['authorization']).toBeUndefined();
    expect(await client.downloadReleaseAsset(ctx, 'octo/hello', { assetId: 105, size: 1 })).toMatchObject({ status: 'unavailable', reason: 'redirect-refused' });
    expect(await client.downloadReleaseAsset(ctx, 'octo/hello', { assetId: 91, size: 99999999999 })).toMatchObject({ status: 'unavailable', reason: 'too-large' });
    expect(http.sent.some((s) => s.url.endsWith('/assets/91'))).toBe(false);
  });

  it('refuses redirects to hosts other than GitHub storage (integrator, wave 23 review)', async () => {
    for (const loc of ['https://169.254.169.254/latest/meta-data', 'https://internal.example/x', 'https://objects.githubusercontent.com.evil.example/x', 'https://u:p@objects.githubusercontent.com/x']) {
      const sent: string[] = [];
      const http: HttpClient = {
        async request(req) {
          sent.push(req.url);
          return { status: 302, headers: { location: loc }, body: new Uint8Array() };
        },
      };
      const client = new GitHubDependencyGraphClient({ http, auth: { installationToken: async () => TOKEN }, clock: fixedClock('2026-12-02T00:00:00.000Z') });
      expect(await client.downloadReleaseAsset({ ...tenantContext('t1'), logger: new RecordingLogger() }, 'octo/hello', { assetId: 7, size: 1 }), loc).toMatchObject({ reason: 'redirect-refused' });
      expect(sent, loc).toHaveLength(1);
    }
  });

  it('recognises SBOM asset names', () => {
    for (const n of ['app.cdx.json', 'app.spdx.json', 'bom.json', 'bom.xml', 'sbom.json', 'app_1.0_sbom.json', 'app-sbom.spdx.json', 'x.cyclonedx.json', 'image.spdx'])
      expect(isSbomAssetName(n), n).toBe(true);
    for (const n of ['app.tar.gz', 'checksums.txt', 'bomb.json', 'notes.json', 'package.json']) expect(isSbomAssetName(n), n).toBe(false);
  });
});
