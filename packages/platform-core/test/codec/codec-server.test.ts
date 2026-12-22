import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { FakeKms, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { TenantPayloadCodec, createCodecServerHandler, type CodecRequestContext } from '../../src/codec/index.js';

// Loopback-only HTTP server: no external network.
const kms = new FakeKms();
const codecs = new Map([
  ['vc-t-a', new TenantPayloadCodec('t-a', kms)],
  ['vc-t-b', new TenantPayloadCodec('t-b', kms)],
]);
const authCalls: CodecRequestContext[] = [];
const logger = new RecordingLogger();
const handler = createCodecServerHandler(
  (ns) => codecs.get(ns) ?? null,
  (req: IncomingMessage, ctx) => {
    authCalls.push(ctx);
    return req.headers.authorization === 'Bearer ok';
  },
  { allowedOrigins: ['https://temporal.example'], maxBodyBytes: 64 * 1024, logger },
);

let server: Server;
let base: string;
beforeAll(async () => {
  server = createServer((req, res) => void handler(req, res));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});

const b64 = (s: string) => Buffer.from(s).toString('base64');
const plainBody = { payloads: [{ metadata: { encoding: b64('json/plain') }, data: b64('{"token":"s3cr3t-value"}') }] };

async function call(path: string, body: unknown, headers: Record<string, string> = {}, method = 'POST') {
  const res = await fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', authorization: 'Bearer ok', 'x-namespace': 'vc-t-a', ...headers },
    body: method === 'POST' ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  });
  const text = await res.text();
  return { status: res.status, headers: res.headers, json: text ? (JSON.parse(text) as { payloads?: { metadata: Record<string, string>; data?: string }[]; error?: string }) : null };
}

describe('codec server', () => {
  it('encodes then decodes (Temporal codec-server protocol)', async () => {
    const encoded = await call('/encode', plainBody);
    expect(encoded.status).toBe(200);
    const p = encoded.json!.payloads![0]!;
    expect(Buffer.from(p.metadata.encoding!, 'base64').toString()).toBe('binary/encrypted');
    expect(Buffer.from(p.data!, 'base64').toString('latin1')).not.toContain('s3cr3t-value');
    const decoded = await call('/decode', encoded.json);
    expect(decoded.status).toBe(200);
    expect(decoded.json).toEqual(plainBody);
    expect(authCalls.slice(-2)).toEqual([{ namespace: 'vc-t-a', operation: 'encode' }, { namespace: 'vc-t-a', operation: 'decode' }]);
  });

  it('supports a path prefix', async () => {
    expect((await call('/codec/encode', plainBody)).status).toBe(200);
  });

  it('denies unauthorized requests before touching the codec', async () => {
    const r = await call('/decode', plainBody, { authorization: 'Bearer nope' });
    expect(r.status).toBe(403);
    expect(logger.lines.some((l) => l.msg === 'codec request denied')).toBe(true);
  });

  it("does not decode another tenant's payloads", async () => {
    const encoded = await call('/encode', plainBody);
    const r = await call('/decode', encoded.json, { 'x-namespace': 'vc-t-b' });
    expect(r.status).toBe(400);
    expect(JSON.stringify(r.json)).not.toContain('s3cr3t');
  });

  it('validates requests', async () => {
    expect((await call('/decode', plainBody, { 'x-namespace': '' })).status).toBe(400);
    expect((await call('/decode', plainBody, { 'x-namespace': 'vc-unknown' })).status).toBe(404);
    expect((await call('/other', plainBody)).status).toBe(404);
    expect((await call('/decode', null, {}, 'GET')).status).toBe(405);
    expect((await call('/decode', '{not json')).status).toBe(400);
    expect((await call('/decode', { nope: 1 })).status).toBe(400);
    expect((await call('/decode', { payloads: [{ data: '***' }] })).status).toBe(400);
    expect((await call('/encode', { payloads: [{ data: 'A'.repeat(70 * 1024) }] })).status).toBe(413);
  });

  it('answers CORS preflight only for allowed origins', async () => {
    const ok = await fetch(base + '/decode', { method: 'OPTIONS', headers: { origin: 'https://temporal.example' } });
    expect(ok.status).toBe(204);
    expect(ok.headers.get('access-control-allow-origin')).toBe('https://temporal.example');
    expect(ok.headers.get('access-control-allow-headers')).toMatch(/X-Namespace/);
    const bad = await fetch(base + '/decode', { method: 'OPTIONS', headers: { origin: 'https://evil.example' } });
    expect(bad.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('never logs payload contents', () => {
    expect(JSON.stringify(logger.lines)).not.toContain('s3cr3t');
  });
});
