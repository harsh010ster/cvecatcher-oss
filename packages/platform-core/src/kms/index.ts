// Per-tenant envelope encryption (see ./README.md).
export { EnvelopeKms, DATA_KEY_BYTES, type DataKeyProvider, type EnvelopeKmsOptions, type KmsProviderKey } from './envelope.js';
export { LocalKms, LocalDataKeyProvider, parseMasterKey, MASTER_KEY_ENV } from './local.js';
export { AwsKms, AwsKmsDataKeyProvider, awsKmsApi, awsRegionFromKeyArn, type AwsKmsApi, type AwsKmsOptions } from './aws.js';
export { PgSecretStore, secretAad } from './secret-store.js';
export { KmsDecryptError, KmsKeyError } from './errors.js';
// Field encryption for customer-confidential columns (see ./README.md).
export {
  FieldCipher, TenantFieldCipher, FieldKeyVersionError, isFieldCiphertext, fieldKeyVersion, resolveFieldCipher,
  type FieldRef, type FieldCipherOption,
} from './field-cipher.js';
export {
  backfillFieldEncryption, reencryptFields, plaintextRemaining, hasColumn, clearColumnCache, toBytes, encSql, parseJsonColumn,
  type FieldEncryptionTable, type FieldJobOptions, type FieldJobResult,
} from './field-backfill.js';
// Keyed routing hash of repository names (targets.ref_route), see ./README.md.
export {
  RepoRouteKey, RepoRouteHasher, RepoRouteRotationError, REPO_ROUTE_KEY_SCOPE, REPO_ROUTE_DIGEST_BYTES, normalizeRouteRef, repoRouteDigest,
  resolveRepoRouteKey, type RepoRouteKeyOption,
} from './route-key.js';
