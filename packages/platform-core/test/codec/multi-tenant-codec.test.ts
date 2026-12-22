import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Payload, SerializationContext } from '@temporalio/common';
import { TenantIsolationError } from '@cvecatcher/contracts';
import { FakeKms } from '@cvecatcher/contracts/fakes';
import {
  MultiTenantPayloadCodec,
  TENANT_METADATA_KEY,
  TenantPayloadCodec,
  tenantFromWorkflowId,
  workerPayloadCodec,
} from '../../src/codec/index.js';
import { LocalKms } from '../../src/kms/index.js';
import type { Db } from '../../src/runtime/index.js';
import { keysDb, masterKey } from '../kms/helpers.js';

const utf8 = (s: string) => new TextEncoder().encode(s);
const str = (b: Uint8Array | null | undefined) => (b ? new TextDecoder().decode(b) : undefined);
const json = (value: unknown): Payload => ({ metadata: { encoding: utf8('json/plain') }, data: utf8(JSON.stringify(value)) });
const wf = (workflowId: string): SerializationContext => ({ type: 'workflow', namespace: 'default', workflowId });
const act = (workflowId: string): SerializationContext => ({ type: 'activity', namespace: 'default', workflowId, activityId: '1', isLocal: false });

let db: Db;
let kms: LocalKms;
beforeAll(async () => {
  db = await keysDb();
  kms = new LocalKms(db, masterKey());
});
afterAll(async () => {
  await db.close();
});

/** What the hosted worker builds from its deployment-tenant codec (apps/worker/src/temporal.ts, hosted mode). */
const hostedWorker = () => workerPayloadCodec(new TenantPayloadCodec('t-system', kms), { hosted: true });

describe('hosted worker codec (WP-117, PR #107 finding 1)', () => {
  it('decodes the payload the API encoded for workspace B (the single-tenant codec refused it)', async () => {
    const apiSide = new TenantPayloadCodec('t-b', kms); // the hosted API's codec for workspace t-b
    const [enc] = await apiSide.encode([json({ x: 1 })]);
    await expect(new TenantPayloadCodec('t-system', kms).decode([enc!])).rejects.toThrow(TenantIsolationError); // before
    const [dec] = await hostedWorker().decode([enc!], wf('inventory:t-b:add:0123456789abcdef'));
    expect(str(dec!.data)).toBe('{"x":1}');
    // also without a context (codec server, tooling)
    const [dec2] = await hostedWorker().decode([enc!]);
    expect(str(dec2!.data)).toBe('{"x":1}');
  });

  it('refuses a tampered vc-tenant: relabelled ciphertext does not decrypt, and a label that contradicts the workflow is refused', async () => {
    const [enc] = await new TenantPayloadCodec('t-b', kms).encode([json({ secret: 'b-only' })]);
    const relabelled: Payload = { ...enc!, metadata: { ...enc!.metadata, [TENANT_METADATA_KEY]: utf8('t-a') } };
    await expect(hostedWorker().decode([relabelled])).rejects.toThrow();
    await expect(hostedWorker().decode([relabelled], wf('inventory:t-a'))).rejects.toThrow();
    // the label is genuine (t-b) but the workflow is workspace A's: refused before any key is used
    await expect(hostedWorker().decode([enc!], wf('inventory:t-a:add:1'))).rejects.toThrow(TenantIsolationError);
    await expect(hostedWorker().decode([enc!], act('lifecycle:finding:t-a|CVE-1|x|team'))).rejects.toThrow(TenantIsolationError);
    // a label that is not a tenant id at all
    const junk: Payload = { ...enc!, metadata: { ...enc!.metadata, [TENANT_METADATA_KEY]: utf8('../t-a') } };
    await expect(hostedWorker().decode([junk])).rejects.toThrow(TenantIsolationError);
    const none: Payload = { ...enc!, metadata: { encoding: enc!.metadata!['encoding']!, 'vc-codec': utf8('v1') } };
    await expect(hostedWorker().decode([none])).rejects.toThrow(TenantIsolationError);
  });

  it("encodes with the workflow's workspace key: only that workspace's codec (the API's) can read it", async () => {
    const worker = hostedWorker();
    for (const [ctx, tenant] of [
      [wf('detect:t-b'), 't-b'],
      [act('planned-rescan:t-b-2026-11-30T03:00:00Z'), 't-b'],
      [wf('lifecycle:finding:t-b|CVE-2026-1|asset|team'), 't-b'],
      [wf('inventory:t-b:planned:planned-rescan:t-b-2026-11-30T03:00:00Z'), 't-b'],
      [wf('advisory-sync:osv'), 't-system'],
      [undefined, 't-system'],
    ] as const) {
      const [enc] = await worker.encode([json({ t: tenant })], ctx);
      expect(str(enc!.metadata![TENANT_METADATA_KEY])).toBe(tenant);
      const [dec] = await new TenantPayloadCodec(tenant, kms).decode([enc!]);
      expect(str(dec!.data)).toBe(JSON.stringify({ t: tenant }));
      await expect(new TenantPayloadCodec('t-a', kms).decode([enc!])).rejects.toThrow(TenantIsolationError);
    }
  });

  it('remembers the workspace of a workflow whose id names none, from the payloads it decoded', async () => {
    const worker = new MultiTenantPayloadCodec(new FakeKms(), { fallbackTenantId: 't-system', maxRememberedWorkflows: 2 });
    const [enc] = await new TenantPayloadCodec('t-b', new FakeKms()).encode([json(1)]);
    await worker.decode([enc!], wf('custom-1'));
    expect(worker.tenantFor(wf('custom-1'))).toBe('t-b');
    expect(worker.tenantFor(act('custom-1'))).toBe('t-b');
    // once known, a payload of another workspace for that workflow is refused
    const [other] = await new TenantPayloadCodec('t-a', new FakeKms()).encode([json(2)]);
    await expect(worker.decode([other!], wf('custom-1'))).rejects.toThrow(TenantIsolationError);
    // bounded: the oldest is forgotten first
    await worker.decode([enc!], wf('custom-2'));
    await worker.decode([enc!], wf('custom-3'));
    expect(worker.tenantFor(wf('custom-1'))).toBe('t-system');
    expect(worker.tenantFor(wf('custom-3'))).toBe('t-b');
  });

  it('passes unencrypted payloads through and keeps the self-hosted codec unchanged', async () => {
    const plain = json({ a: 1 });
    expect(await hostedWorker().decode([plain])).toEqual([plain]);
    const selfHosted = new TenantPayloadCodec('t-system', kms);
    expect(workerPayloadCodec(selfHosted, { hosted: false })).toBe(selfHosted);
    expect(hostedWorker()).toBeInstanceOf(MultiTenantPayloadCodec);
  });
});

describe('tenantFromWorkflowId', () => {
  it.each([
    ['inventory:t-1', 't-1'],
    ['inventory:t-1:scheduled-2026-11-30T03:00:00Z', 't-1'],
    ['detect:t-1', 't-1'],
    ['packagewatch:t-1', 't-1'],
    ['detect-keepalive:t-1-2026-11-30T03:00:00.123Z', 't-1'],
    ['weekly-digest:t-1', 't-1'],
    ['triage:finding:t-1|GHSA-x|a|b', 't-1'],
    ['remediation:finding:t-1|CVE-1|a|b', 't-1'],
    ['advisory-sync:osv', undefined],
    ['hosted-maintenance', undefined],
    ['erasure-sweep', undefined],
    ['inventory:', undefined],
  ])('%s -> %s', (id, tenant) => {
    expect(tenantFromWorkflowId(id)).toBe(tenant);
  });
});
