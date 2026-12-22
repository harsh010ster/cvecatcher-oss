import { afterEach, describe, expect, it, vi } from 'vitest';
import { DecryptCommand, GenerateDataKeyCommand, KMSClient } from '@aws-sdk/client-kms';
import { kmsConformance } from '@cvecatcher/contracts/conformance';
import { AwsKms, KmsDecryptError, KmsKeyError, awsKmsApi, awsRegionFromKeyArn } from '../../src/kms/index.js';
import type { Db } from '../../src/runtime/index.js';
import { KEY_ARNS, MockAwsKms, keysDb } from './helpers.js';

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

const dbs: Db[] = [];
async function freshDb() {
  const db = await keysDb();
  dbs.push(db);
  return db;
}
afterEach(async () => {
  await Promise.all(dbs.splice(0).map((d) => d.close()));
});

kmsConformance('aws-kms (mocked KMS client)', async () => new AwsKms(await freshDb(), { region: 'eu', keyArns: KEY_ARNS, api: new MockAwsKms() }));

describe('AwsKms', () => {
  it('generates the data key under the region ARN with a tenant encryption context, once per tenant', async () => {
    const db = await freshDb();
    const api = new MockAwsKms();
    const kms = new AwsKms(db, { region: 'us', keyArns: KEY_ARNS, api });
    await kms.encrypt('t-a', enc('1'), 'ctx');
    await kms.encrypt('t-a', enc('2'), 'ctx');
    expect(api.calls).toEqual([{ op: 'generateDataKey', keyId: KEY_ARNS.us, context: { vc_tenant: 't-a', vc_key_version: '1' } }]);
    const row = await db.admin((sql) => sql.query<{ provider: string; key_ref: string }>(`SELECT provider, key_ref FROM tenant_keys`));
    expect(row.rows).toEqual([{ provider: 'aws-kms', key_ref: KEY_ARNS.us }]);
  });

  it('unwraps through KMS Decrypt with the same context on a cold instance', async () => {
    const db = await freshDb();
    const api = new MockAwsKms();
    const ct = await new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api }).encrypt('t-a', enc('hello'), 'ctx');
    const cold = new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api });
    expect(dec(await cold.decrypt('t-a', ct, 'ctx'))).toBe('hello');
    expect(api.calls.at(-1)).toEqual({ op: 'decrypt', keyId: KEY_ARNS.eu, context: { vc_tenant: 't-a', vc_key_version: '1' } });
  });

  it('a wrapped key copied to another tenant cannot be unwrapped (encryption context)', async () => {
    const db = await freshDb();
    const api = new MockAwsKms();
    await new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api }).encrypt('t-a', enc('x'), 'ctx');
    await db.admin((sql) => sql.query(`INSERT INTO tenant_keys (tenant_id, key_version, provider, key_ref, wrapped_key) SELECT 't-evil', key_version, provider, key_ref, wrapped_key FROM tenant_keys WHERE tenant_id = 't-a'`));
    await expect(new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api }).encrypt('t-evil', enc('x'), 'ctx')).rejects.toBeInstanceOf(KmsKeyError);
  });

  it('propagates transient KMS errors (so Temporal retries) but maps key errors to KmsDecryptError', async () => {
    const db = await freshDb();
    const api = new MockAwsKms();
    const ct = await new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api }).encrypt('t-a', enc('x'), 'ctx');
    const throttled = new MockAwsKms();
    throttled.decrypt = async () => { const e = new Error('slow down'); e.name = 'ThrottlingException'; throw e; };
    await expect(new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api: throttled }).decrypt('t-a', ct, 'ctx')).rejects.toThrow('slow down');
    await expect(new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api: new MockAwsKms() }).decrypt('t-a', ct, 'ctx')).rejects.toBeInstanceOf(KmsDecryptError);
  });

  it('refuses to use keys wrapped by another provider', async () => {
    const db = await freshDb();
    await db.admin((sql) => sql.query(`INSERT INTO tenant_keys (tenant_id, key_version, provider, key_ref, wrapped_key) VALUES ('t-a', 1, 'local', 'local:x', '\\x00')`));
    await expect(new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api: new MockAwsKms() }).encrypt('t-a', enc('x'), 'ctx')).rejects.toThrow(/provider "local"/);
  });

  it('requires an ARN for the configured region', async () => {
    const db = await freshDb();
    expect(() => new AwsKms(db, { region: 'us', keyArns: { eu: KEY_ARNS.eu }, api: new MockAwsKms() })).toThrow(/region "us"/);
    expect(() => new AwsKms(db, { region: 'eu', keyArns: { eu: 'not-an-arn' }, api: new MockAwsKms() })).toThrow(KmsKeyError);
  });

  it('parses the AWS region from key and alias ARNs', () => {
    expect(awsRegionFromKeyArn(KEY_ARNS.eu)).toBe('eu-central-1');
    expect(awsRegionFromKeyArn('arn:aws:kms:us-east-1:111122223333:alias/vc')).toBe('us-east-1');
  });

  it('awsKmsApi sends SDK commands through a (stubbed) KMSClient', async () => {
    const client = new KMSClient({ region: 'eu-central-1', credentials: { accessKeyId: 'test', secretAccessKey: 'test' } });
    const mock = new MockAwsKms();
    const send = vi.spyOn(client, 'send').mockImplementation((async (cmd: unknown) => {
      if (cmd instanceof GenerateDataKeyCommand) return mock.generateDataKey(cmd.input as Parameters<MockAwsKms['generateDataKey']>[0]);
      if (cmd instanceof DecryptCommand) return mock.decrypt(cmd.input as Parameters<MockAwsKms['decrypt']>[0]);
      throw new Error('unexpected command');
    }) as never);
    const db = await freshDb();
    const kms = new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api: awsKmsApi(client) });
    const ct = await kms.encrypt('t-a', enc('sdk'), 'ctx');
    kms.clearCache();
    expect(dec(await kms.decrypt('t-a', ct, 'ctx'))).toBe('sdk');
    expect(send.mock.calls.map(([c]) => c.constructor.name)).toEqual(['GenerateDataKeyCommand', 'DecryptCommand']);
    expect((send.mock.calls[0]![0] as GenerateDataKeyCommand).input).toEqual({
      KeyId: KEY_ARNS.eu, KeySpec: 'AES_256', EncryptionContext: { vc_tenant: 't-a', vc_key_version: '1' },
    });
  });
});
