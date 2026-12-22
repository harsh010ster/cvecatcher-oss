# platform-core / kms

Per-tenant envelope encryption: implements `Kms` and `SecretStore` from `@cvecatcher/contracts`.

```ts
import { LocalKms, AwsKms, PgSecretStore } from '@cvecatcher/platform-core';

// dev / self-hosted / air-gapped: master key from VC_MASTER_KEY (base64, 32 bytes)
const kms = LocalKms.fromEnv(db, { logger });
// hosted: data keys wrapped by AWS KMS, one key ARN per cvecatcher region
const kms = new AwsKms(db, { region: 'eu', keyArns: { eu: 'arn:aws:kms:eu-central-1:…:key/…', us: '…' }, logger });

const ct = await kms.encrypt(tenantId, bytes, 'temporal-payload');
const secrets = new PgSecretStore(db, kms);
await secrets.put(tenantId, 'slack.bot-token', token);
```

## Design
- **Envelope.** Each tenant has a random 256-bit data key, created on first `encrypt`, stored wrapped in
  `tenant_keys` (migration `platform_core_0200_keys.sql`). Plaintext data keys live only in process memory (cached).
  `decrypt` never creates a key.
- **Ciphertext:** `"vck" 0x01 | key_version u32 | iv(12) | tag(16) | body`, AES-256-GCM,
  AAD = `tenantId + "|" + aad`. A ciphertext only decrypts for its tenant and context; wrong tenant, wrong aad and
  tampering all raise `KmsDecryptError` with the same message (no oracle).
- **Wrapping.** `LocalKms`: AES-256-GCM under the master key, AAD `vc-tenant-key|<tenant>|<version>`; `key_ref` is
  `local:<sha256(master)[0..16]>` so a wrong master key fails clearly. `AwsKms`: `GenerateDataKey`/`Decrypt` under the
  region's key ARN with encryption context `{vc_tenant, vc_key_version}` (visible in CloudTrail; a row copied to another
  tenant cannot be unwrapped). The AWS client region is taken from the ARN. Throttling/network errors propagate
  unchanged so Temporal retries; key errors become `KmsKeyError`/`KmsDecryptError`. `AwsKmsApi` is a narrow
  interface; `awsKmsApi(new KMSClient(...))` adapts the SDK.
- **Rotation.** `rotate(tenantId)` appends a new key version; new ciphertexts use it, old ones still decrypt. Other
  processes keep using their cached version until restart or `clearCache()` (both versions stay valid).
  Re-wrapping under a new master key is not implemented yet.
- **Tables.** `tenant_keys` is RLS-forced and append-only for `vc_app` (SELECT, INSERT). `tenant_secrets` is RLS-forced
  with full CRUD; values are encrypted with aad `secret:<name>`, so swapping rows between names fails.
- **Logs.** Only `tenant_id`, `key_version` and the provider are logged; never key material, plaintext or ciphertext.

## Field encryption

Customer-confidential columns are sealed with the workspace's own data key by `FieldCipher` (`field-cipher.ts`).

```ts
import { FieldCipher, LocalKms } from '@cvecatcher/platform-core';

const kms = LocalKms.fromEnv(db, { logger });      // the first EnvelopeKms built on `db` ...
const cipher = FieldCipher.for(db);                 // ... is that Db's field-cipher source (or FieldCipher.of(kms))
const c = await cipher!.forTenant(tenantId, { create: true });
const ct = c.sealJson({ table: 'findings', column: 'body', rowId: id }, finding);   // sync: AES-GCM only
const back = c.openJson<Finding>({ table: 'findings', column: 'body', rowId: id }, ct);
const idx = c.blindIndex('target.ref', 'acme/payments');                            // HMAC-SHA256
```

- **Keys.** Per key version, field key = HKDF-SHA256(data key, info `vc-field|v1`); blind-index key = HKDF(data key
  **version 1**, info `vc-index|v1`), so index values stay valid across rotation. `forTenant` unwraps every key version of
  the workspace once (EnvelopeKms caches them) and caches the derived keys: sealing and opening never call the KMS or
  the database. Stores resolve the cipher *before* opening their transaction (PGlite transactions are exclusive).
- **Format.** `"vcf" | format | key_version u32 | iv(12) | tag(16) | body`, AES-256-GCM, AAD =
  JSON `[tenant, table, column, rowId, format]`: ciphertext copied to another row, column or workspace fails with
  `KmsDecryptError('authentication failed')` (no oracle). Format `0x02` = raw DEFLATE (level 1) before encryption, used
  from 4 KiB (SBOM component lists; Postgres used to TOAST-compress the JSONB, ciphertext cannot be compressed later).
- **Wiring.** The stores (`PgFindingRepository`, `PgTriageStore`, `PgTargetRepository`, `PgSbomRepository`,
  `PgInventoryDeltaRepository`) take `{ fieldCipher }`: default = `FieldCipher.for(db)` at call time, so every app that
  builds a `LocalKms`/`AwsKms` on its Db encrypts without new wiring; `null` = plaintext (tests, tools without a KMS).
  Without a cipher a store still reads plaintext rows; it cannot read ciphertext (KmsDecryptError).
- **Rotation.** `kms.rotate(t)` notifies the FieldCipher (cache dropped); new writes use the new version. Another process
  meeting an unknown version gets `FieldKeyVersionError` inside `cipher.run()`, which reloads the keys and re-runs once.
  `reencrypt*Fields` re-seals rows of older versions.
- **Rollout** (`field-backfill.ts`): `hasColumn` detects whether the plaintext column still exists;
  `backfillFieldEncryption` encrypts plaintext rows 500 per transaction (`FOR UPDATE SKIP LOCKED`, idempotent, resumable);
  `plaintextRemaining` is the gate for the `*_0990_drop_plaintext.sql.pending` migrations.
- **Reads** select ciphertext as `encode(col, 'base64')` (`encSql`): PGlite decodes bytea results slowly in JS.
- **Crypto-shredding.** Erasure deletes `tenant_keys` last and calls `kms.clearCache()` (keyCaches); FieldCipher listens
  and forgets its derived keys.

## Repository routing key

Webhook routing has to find a repository in **every** workspace that scans it, so a per-workspace blind index cannot
serve it. `targets.ref_route` is instead a keyed digest under one deployment-wide routing key (`route-key.ts`):

```ts
import { RepoRouteKey, LocalKms } from '@cvecatcher/platform-core';

const kms = LocalKms.fromEnv(db, { logger });   // or AwsKms: the first EnvelopeKms built on `db` ...
const key = RepoRouteKey.for(db)!;              // ... is that Db's routing-key source (or RepoRouteKey.of(kms))
const h = await key.current();                  // writers: newest version (creates version 1 on first use)
const route = h!.digest('Acme/API');            // HMAC-SHA256(routing key v, lower(repo)), stored with version h.version
const tries = await key.lookupDigests('acme/api'); // lookups: current and previous version, newest first; never creates
```

- **Key.** The routing key's data key lives in `tenant_keys` under the reserved scope `platform:repo-route` (no workspace
  has that id), wrapped by the master key like a workspace data key: LocalKms AAD `vc-tenant-key|platform:repo-route|v`,
  AWS KMS encryption context `vc_tenant=platform:repo-route` (visible in CloudTrail). Routing key v =
  HKDF-SHA256(data key v, info `vc-route|v1`). Never stored unwrapped, never logged.
- **Who has it.** Every process that builds an EnvelopeKms on its Db: apps/api and apps/worker (they write targets),
  apps/webhook-bridge (it routes webhooks). All three already read `VC_KMS_MODE` with `VC_MASTER_KEY` / the AWS key ARN;
  no new configuration. A process without a KMS writes no digest (only the plaintext ref, until the drop migration).
  On AWS KMS the key is per database: each region's database gets its own, wrapped by that region's key ARN.
- **Versions** are re-read from `tenant_keys` on each call (one indexed read; unwrapped keys are cached), so a rotation
  by another process is seen at once.
- **Rotation.** `key.rotate((v) => repoRoutesPending(db, v))` appends a version, and refuses (`RepoRouteRotationError`)
  while rows are not on the current version yet; then run `rehashRepoRoutes` (inventory) for every workspace. Because
  rotation waits for the rehash, "current and previous" always covers every row.
