import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Payload } from '@temporalio/common';
import { FakeKms } from '@cvecatcher/contracts/fakes';
import {
  ENCRYPTED_ENCODING,
  TenantPayloadCodec,
  deserializePayload,
  serializePayload,
} from '../../src/codec/index.js';
import { LocalKms } from '../../src/kms/index.js';
import type { Db } from '../../src/runtime/index.js';
import { keysDb, masterKey } from '../kms/helpers.js';

const utf8 = (s: string) => new TextEncoder().encode(s);
const str = (b: Uint8Array | null | undefined) => (b ? new TextDecoder().decode(b) : undefined);

const SECRET = 'ghs_TopSecretInstallationToken0123456789';
function jsonPayload(value: unknown): Payload {
  return { metadata: { encoding: utf8('json/plain') }, data: utf8(JSON.stringify(value)) };
}

let db: Db;
let kms: LocalKms;
beforeAll(async () => {
  db = await keysDb();
  kms = new LocalKms(db, masterKey());
});
afterAll(async () => {
  await db.close();
});

describe('TenantPayloadCodec', () => {
  it('round-trips payloads, including empty data, binary data and the empty list', async () => {
    const codec = new TenantPayloadCodec('t-a', kms);
    const input: Payload[] = [
      jsonPayload({ token: SECRET, n: 1 }),
      { metadata: { encoding: utf8('binary/null') } },
      { metadata: { encoding: utf8('binary/plain'), 'message-type': utf8('x.y') }, data: new Uint8Array([0, 255, 1, 2]) },
    ];
    const encoded = await codec.encode(input);
    expect(encoded).toHaveLength(3);
    const decoded = await codec.decode(encoded);
    expect(decoded.map((p) => ({ m: Object.fromEntries(Object.entries(p.metadata ?? {}).map(([k, v]) => [k, str(v)])), d: p.data ? [...p.data] : null }))).toEqual(
      input.map((p) => ({ m: Object.fromEntries(Object.entries(p.metadata ?? {}).map(([k, v]) => [k, str(v)])), d: p.data ? [...p.data] : null })),
    );
    expect(await codec.encode([])).toEqual([]);
  });

  it('sets the documented metadata', async () => {
    const [p] = await new TenantPayloadCodec('t-a', kms).encode([jsonPayload('x')]);
    expect(str(p!.metadata!.encoding)).toBe(ENCRYPTED_ENCODING);
    expect(str(p!.metadata!['vc-tenant'])).toBe('t-a');
    expect(Object.keys(p!.metadata!).sort()).toEqual(['encoding', 'vc-codec', 'vc-tenant']);
  });

  it('encoded payload bytes never contain the plaintext (data or metadata)', async () => {
    const codec = new TenantPayloadCodec('t-a', kms);
    const input = { metadata: { encoding: utf8('json/plain'), 'x-hint': utf8('meta-' + SECRET) }, data: utf8(JSON.stringify({ token: SECRET })) };
    const [p] = await codec.encode([input]);
    const allBytes = Buffer.concat([...Object.values(p!.metadata!).map((v) => Buffer.from(v!)), Buffer.from(p!.data!)]).toString('latin1');
    expect(allBytes).not.toContain(SECRET);
    expect(allBytes).not.toContain('json/plain');
    expect(allBytes).not.toContain(Buffer.from(SECRET).toString('base64'));
  });

  it("decoding with another tenant's codec fails", async () => {
    const encoded = await new TenantPayloadCodec('t-a', kms).encode([jsonPayload({ token: SECRET })]);
    await expect(new TenantPayloadCodec('t-b', kms).decode(encoded)).rejects.toThrow();
    // Relabelling the metadata does not help: the Kms binds the ciphertext to t-a.
    const relabelled = encoded.map((p) => ({ ...p, metadata: { ...p.metadata, 'vc-tenant': utf8('t-b') } }));
    await expect(new TenantPayloadCodec('t-b', kms).decode(relabelled)).rejects.toThrow();
  });

  it('rejects tampered payloads and passes non-encrypted payloads through', async () => {
    const codec = new TenantPayloadCodec('t-a', kms);
    const [p] = await codec.encode([jsonPayload('x')]);
    const data = new Uint8Array(p!.data!);
    data[data.length - 1]! ^= 0xff;
    await expect(codec.decode([{ ...p, data }])).rejects.toThrow();
    const plain = jsonPayload('legacy');
    expect(await codec.decode([plain])).toEqual([plain]);
  });

  it('works with any Kms (contracts FakeKms)', async () => {
    const codec = new TenantPayloadCodec('t-a', new FakeKms());
    const [out] = await codec.decode(await codec.encode([jsonPayload({ a: 1 })]));
    expect(str(out!.data)).toBe('{"a":1}');
  });
});

describe('payload serialization', () => {
  it('is deterministic regardless of metadata key order', () => {
    const a = serializePayload({ metadata: { b: utf8('2'), a: utf8('1') }, data: utf8('d') });
    const b = serializePayload({ metadata: { a: utf8('1'), b: utf8('2') }, data: utf8('d') });
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(true);
  });
  it('distinguishes empty data from no data and rejects truncation', () => {
    expect(deserializePayload(serializePayload({ metadata: {}, data: new Uint8Array() })).data).toEqual(new Uint8Array());
    expect(deserializePayload(serializePayload({ metadata: {} })).data).toBeUndefined();
    const bytes = serializePayload({ metadata: { k: utf8('value') }, data: utf8('d') });
    expect(() => deserializePayload(bytes.subarray(0, 9))).toThrow(/truncated/);
  });
});
