/** WP-104 (PR #98 finding 5): the bridge's Temporal client honours VC_TEMPORAL_TLS_DIR, as the worker does. */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { createTemporalClientFactory, loadTemporalTls, temporalTlsFromEnv, type TemporalClientModule, type TemporalTlsConfig } from '../src/temporal.js';

const dir = mkdtempSync(join(tmpdir(), 'vc-bridge-tls-'));
writeFileSync(join(dir, 'tls.crt'), 'CERT');
writeFileSync(join(dir, 'tls.key'), 'KEY');
writeFileSync(join(dir, 'ca.crt'), 'CA');
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function fakeModule() {
  const connects: { address: string; tls?: TemporalTlsConfig }[] = [];
  const clients: { namespace: string; dataConverter?: unknown }[] = [];
  const mod: TemporalClientModule = {
    Connection: { connect: async (o) => { connects.push(o); return { id: 'conn' }; } },
    Client: class {
      constructor(o: { connection: unknown; namespace: string; dataConverter?: unknown }) {
        clients.push({ namespace: o.namespace, ...(o.dataConverter ? { dataConverter: o.dataConverter } : {}) });
      }
    } as unknown as TemporalClientModule['Client'],
  };
  return { mod, connects, clients };
}

describe('bridge Temporal TLS', () => {
  it('reads the variables helm sets', () => {
    expect(temporalTlsFromEnv({ VC_TEMPORAL_TLS_DIR: ' /etc/cvecatcher/temporal-tls ', VC_TEMPORAL_TLS_SERVER_NAME: 'temporal.internal' }))
      .toEqual({ tlsDir: '/etc/cvecatcher/temporal-tls', tlsServerName: 'temporal.internal' });
    expect(temporalTlsFromEnv({ VC_TEMPORAL_TLS_DIR: '  ' })).toEqual({});
  });

  it('loads the client pair, CA and server name; nothing without a directory', async () => {
    const tls = await loadTemporalTls({ tlsDir: dir, tlsServerName: 'temporal.internal' });
    expect(tls?.clientCertPair.crt.toString()).toBe('CERT');
    expect(tls?.clientCertPair.key.toString()).toBe('KEY');
    expect(tls?.serverRootCACertificate?.toString()).toBe('CA');
    expect(tls?.serverNameOverride).toBe('temporal.internal');
    expect(await loadTemporalTls({})).toBeUndefined();
    await expect(loadTemporalTls({ tlsDir: join(dir, 'missing') })).rejects.toThrow();
  });

  it('connects with mTLS when VC_TEMPORAL_TLS_DIR is set (env passed or process env), once for every tenant', async () => {
    const { mod, connects, clients } = fakeModule();
    const clientFor = createTemporalClientFactory({
      address: 'temporal:7233', namespaceFor: () => 'default', env: { VC_TEMPORAL_TLS_DIR: dir }, loadModule: async () => mod,
      dataConverterFor: (t) => ({ codec: t }),
    });
    await clientFor('t-a');
    await clientFor('t-b');
    expect(connects).toHaveLength(1);
    expect(connects[0]!.address).toBe('temporal:7233');
    expect(connects[0]!.tls?.clientCertPair.crt.toString()).toBe('CERT');
    expect(clients).toEqual([{ namespace: 'default', dataConverter: { codec: 't-a' } }, { namespace: 'default', dataConverter: { codec: 't-b' } }]);
  });

  it('plain gRPC without TLS settings (single-server stack), and an explicit tls option wins over env', async () => {
    const plain = fakeModule();
    await createTemporalClientFactory({ address: 'temporal:7233', env: {}, loadModule: async () => plain.mod })('t-a');
    expect(plain.connects[0]).toEqual({ address: 'temporal:7233' });
    const explicit = fakeModule();
    await createTemporalClientFactory({ address: 'x:7233', tls: {}, env: { VC_TEMPORAL_TLS_DIR: dir }, loadModule: async () => explicit.mod })('t-a');
    expect(explicit.connects[0]!.tls).toBeUndefined();
  });

  it('a missing certificate fails the call and the next call retries the connection', async () => {
    const { mod, connects } = fakeModule();
    const clientFor = createTemporalClientFactory({ address: 'x:7233', tls: { tlsDir: join(dir, 'nope') }, loadModule: async () => mod });
    await expect(clientFor('t-a')).rejects.toThrow();
    await expect(clientFor('t-a')).rejects.toThrow();
    expect(connects).toHaveLength(0);
  });
});
