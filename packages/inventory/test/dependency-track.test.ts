import { describe, expect, it } from 'vitest';
import type { HttpClient, OpenVexDocument } from '@cvecatcher/contracts';
import { InMemorySecretStore, RecordingLogger, T, sampleAsset, sampleSbom, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { DEPENDENCY_TRACK_API_KEY_SECRET, DependencyTrackConfigError, DependencyTrackError, DependencyTrackRestClient } from '../src/dependency-track.js';

const BASE = 'https://dtrack.example.test';
const API_KEY = 'odt_SuperSecretApiKey0123456789';
const PROJECT = '2f1c7b4e-8a1d-4c55-9b0e-6d3f2a1b0c9e';

/** Records full requests (headers + body) on top of RecordedHttpClient's replay. */
class CapturingHttp implements HttpClient {
  readonly sent: Parameters<HttpClient['request']>[0][] = [];
  constructor(private readonly inner: RecordedHttpClient) {}
  request(req: Parameters<HttpClient['request']>[0]) {
    this.sent.push(req);
    return this.inner.request(req);
  }
}

async function setup(recordings: ConstructorParameters<typeof RecordedHttpClient>[0], withKey = true) {
  const secrets = new InMemorySecretStore();
  if (withKey) await secrets.put(T, DEPENDENCY_TRACK_API_KEY_SECRET, API_KEY);
  const http = new CapturingHttp(new RecordedHttpClient(recordings));
  return { http, client: new DependencyTrackRestClient({ http, secrets, baseUrl: `${BASE}/` }) };
}

const decode = (b64: string) => JSON.parse(Buffer.from(b64, 'base64').toString('utf8')) as Record<string, unknown>;
const bodyOf = (req: { body?: string | Uint8Array }) => JSON.parse(String(req.body)) as Record<string, string | boolean>;

describe('DependencyTrackRestClient.uploadSbom', () => {
  const target = sampleTarget();
  const sbom = sampleSbom([sampleAsset('lodash', '4.17.20')]);

  it('PUTs the BOM with autoCreate, name = target.ref, version = sourceRevision, and returns the project uuid', async () => {
    const { http, client } = await setup({
      [`PUT ${BASE}/api/v1/bom`]: { body: { token: 'a1b2c3' } },
      [`GET ${BASE}/api/v1/project/lookup?name=acme%2Fpayments&version=abc123`]: { body: { uuid: PROJECT, name: 'acme/payments', version: 'abc123' } },
    });
    const ctx = tenantContext(T);
    expect(await client.uploadSbom(ctx, target, sbom)).toEqual({ projectUuid: PROJECT });

    const put = http.sent[0]!;
    expect(put.method).toBe('PUT');
    expect(put.headers).toMatchObject({ 'x-api-key': API_KEY, 'content-type': 'application/json' });
    const body = bodyOf(put);
    expect(body).toMatchObject({ projectName: 'acme/payments', projectVersion: 'abc123', autoCreate: true, isLatest: true });
    const bom = decode(String(body.bom));
    expect(bom).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6' });
    expect(bom.components).toEqual([expect.objectContaining({ 'bom-ref': 'pkg:npm/lodash@4.17.20', purl: 'pkg:npm/lodash@4.17.20' })]);

    expect(JSON.stringify((ctx.logger as RecordingLogger).lines)).not.toContain(API_KEY);
  });

  it('throws DependencyTrackError on HTTP errors without leaking the key', async () => {
    const { client } = await setup({ [`PUT ${BASE}/api/v1/bom`]: { status: 401, body: 'Unauthorized' } });
    const ctx = tenantContext(T);
    const err = await client.uploadSbom(ctx, target, sbom).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DependencyTrackError);
    expect((err as DependencyTrackError).status).toBe(401);
    expect(String(err)).not.toContain(API_KEY);
    expect(JSON.stringify((ctx.logger as RecordingLogger).lines)).not.toContain(API_KEY);
  });

  it('requires the API key in the SecretStore and sends nothing without it', async () => {
    const { http, client } = await setup({}, false);
    await expect(client.uploadSbom(tenantContext(T), target, sbom)).rejects.toThrow(DependencyTrackConfigError);
    expect(http.sent).toEqual([]);
  });

  it('refuses an SBOM of another target', async () => {
    const { client } = await setup({});
    await expect(client.uploadSbom(tenantContext(T), sampleTarget({ id: 'other' }), sbom)).rejects.toThrow(/does not belong/);
  });
});

describe('DependencyTrackRestClient.pushVex', () => {
  const target = sampleTarget();
  const openVex: OpenVexDocument = {
    '@context': 'https://openvex.dev/ns/v0.2.0', '@id': 'https://example.com/vex/t-acme/1', author: 'cvecatcher', timestamp: '2026-11-20T10:00:00.000Z', version: 1,
    statements: [{ vulnerability: { name: 'CVE-2021-23337' }, products: [{ '@id': 'pkg:npm/lodash@4.17.20' }], status: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', timestamp: '2026-11-20T10:00:00.000Z' }],
  };
  const list = `GET ${BASE}/api/v1/project?name=acme%2Fpayments&excludeInactive=true`;

  it('translates OpenVEX to CycloneDX VEX and PUTs it to the latest project version', async () => {
    const { http, client } = await setup({
      [list]: { body: [
        { uuid: 'old', name: 'acme/payments', version: 'aaa', isLatest: false, lastBomImport: 2 },
        { uuid: PROJECT, name: 'acme/payments', version: 'abc123', isLatest: true, lastBomImport: 1 },
        { uuid: 'nope', name: 'acme/payments-legacy', version: 'x', isLatest: true },
      ] },
      [`PUT ${BASE}/api/v1/vex`]: { body: { token: 't' } },
    });
    await client.pushVex(tenantContext(T), target, JSON.stringify(openVex));
    const put = http.sent[1]!;
    const body = bodyOf(put);
    expect(body.project).toBe(PROJECT);
    expect(decode(String(body.vex))).toMatchObject({
      bomFormat: 'CycloneDX',
      vulnerabilities: [{ id: 'CVE-2021-23337', analysis: { state: 'not_affected', justification: 'code_not_reachable' }, affects: [{ ref: 'pkg:npm/lodash@4.17.20' }] }],
    });
  });

  it('falls back to the most recent BOM import when no version is flagged latest', async () => {
    const { http, client } = await setup({
      [list]: { body: [{ uuid: 'a', name: 'acme/payments', lastBomImport: 1 }, { uuid: 'b', name: 'acme/payments', lastBomImport: 5 }] },
      [`PUT ${BASE}/api/v1/vex`]: { body: '' },
    });
    await client.pushVex(tenantContext(T), target, JSON.stringify(openVex));
    expect(bodyOf(http.sent[1]!).project).toBe('b');
  });

  it('fails when the target has no project yet, or the VEX is malformed', async () => {
    const { client } = await setup({ [list]: { body: [] } });
    await expect(client.pushVex(tenantContext(T), target, JSON.stringify(openVex))).rejects.toThrow(/no Dependency-Track project/);
    await expect(client.pushVex(tenantContext(T), target, '{nope')).rejects.toThrow(/not valid JSON/);
    await expect(client.pushVex(tenantContext(T), target, '{}')).rejects.toThrow(/not an OpenVEX/);
  });
});
