/**
 * Temporal PayloadCodec that encrypts every payload with the tenant's Kms data key.
 * Runs in the worker/client process (data converter), never inside the workflow sandbox.
 */
import type { Payload, PayloadCodec } from '@temporalio/common';
import { TenantIsolationError, type Kms, type TenantId } from '@cvecatcher/contracts';

export const ENCRYPTED_ENCODING = 'binary/encrypted';
export const TENANT_METADATA_KEY = 'vc-tenant';
export const CODEC_VERSION_METADATA_KEY = 'vc-codec';
export const CODEC_VERSION = 'v1';
/** Kms AAD for Temporal payloads. */
export const PAYLOAD_AAD = 'temporal-payload';

const utf8 = new TextEncoder();
const fromUtf8 = (b: Uint8Array | null | undefined) => (b ? new TextDecoder().decode(b) : undefined);

/**
 * One instance per tenant (one Temporal namespace per tenant).
 * Encoded payload: metadata { encoding: "binary/encrypted", "vc-tenant": tenantId, "vc-codec": "v1" },
 * data = Kms.encrypt(tenantId, serialize(original payload), "temporal-payload").
 * Payloads that are not "binary/encrypted" are passed through on decode (Temporal convention).
 */
export class TenantPayloadCodec implements PayloadCodec {
  constructor(
    readonly tenantId: TenantId,
    /** Read by workerPayloadCodec to build the hosted worker's multi-tenant codec over the same Kms. */
    readonly kms: Kms,
  ) {
    if (!tenantId) throw new Error('TenantPayloadCodec: tenantId required');
  }

  async encode(payloads: Payload[]): Promise<Payload[]> {
    return Promise.all(
      payloads.map(async (p) => ({
        metadata: {
          encoding: utf8.encode(ENCRYPTED_ENCODING),
          [TENANT_METADATA_KEY]: utf8.encode(this.tenantId),
          [CODEC_VERSION_METADATA_KEY]: utf8.encode(CODEC_VERSION),
        },
        data: await this.kms.encrypt(this.tenantId, serializePayload(p), PAYLOAD_AAD),
      })),
    );
  }

  async decode(payloads: Payload[]): Promise<Payload[]> {
    return Promise.all(
      payloads.map(async (p) => {
        if (fromUtf8(p.metadata?.encoding) !== ENCRYPTED_ENCODING) return p;
        const owner = fromUtf8(p.metadata?.[TENANT_METADATA_KEY]);
        if (owner !== this.tenantId) throw new TenantIsolationError('payload belongs to another tenant');
        const version = fromUtf8(p.metadata?.[CODEC_VERSION_METADATA_KEY]);
        if (version !== CODEC_VERSION) throw new Error(`TenantPayloadCodec: unsupported codec version "${version ?? ''}"`);
        if (!p.data) throw new Error('TenantPayloadCodec: encrypted payload has no data');
        return deserializePayload(await this.kms.decrypt(this.tenantId, p.data, PAYLOAD_AAD));
      }),
    );
  }
}

/**
 * Deterministic binary form of a Payload (no protobuf dependency):
 *   u32 entryCount | (u32 keyLen | key utf8 | u32 valLen | val)* sorted by key | u8 hasData | data...
 */
export function serializePayload(p: Payload): Uint8Array {
  const entries = Object.entries(p.metadata ?? {})
    .filter((e): e is [string, Uint8Array] => e[1] != null)
    .map(([k, v]) => [utf8.encode(k), v] as const)
    .sort(([a], [b]) => Buffer.compare(a, b));
  const data = p.data ?? null;
  let size = 4 + 1 + (data?.length ?? 0);
  for (const [k, v] of entries) size += 8 + k.length + v.length;
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  let off = 0;
  view.setUint32(off, entries.length); off += 4;
  for (const [k, v] of entries) {
    view.setUint32(off, k.length); off += 4; out.set(k, off); off += k.length;
    view.setUint32(off, v.length); off += 4; out.set(v, off); off += v.length;
  }
  out[off] = data ? 1 : 0; off += 1;
  if (data) out.set(data, off);
  return out;
}

export function deserializePayload(bytes: Uint8Array): Payload {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let off = 0;
  const need = (n: number) => { if (off + n > bytes.length) throw new Error('TenantPayloadCodec: truncated payload'); };
  need(4);
  const count = view.getUint32(off); off += 4;
  const metadata: Record<string, Uint8Array> = {};
  for (let i = 0; i < count; i++) {
    need(4); const kl = view.getUint32(off); off += 4;
    need(kl); const k = new TextDecoder().decode(bytes.subarray(off, off + kl)); off += kl;
    need(4); const vl = view.getUint32(off); off += 4;
    need(vl); metadata[k] = bytes.slice(off, off + vl); off += vl;
  }
  need(1);
  const hasData = bytes[off] === 1; off += 1;
  return hasData ? { metadata, data: bytes.slice(off) } : { metadata };
}
