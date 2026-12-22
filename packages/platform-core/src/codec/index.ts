// Temporal payload encryption (see ./README.md).
export {
  TenantPayloadCodec,
  serializePayload,
  deserializePayload,
  ENCRYPTED_ENCODING,
  TENANT_METADATA_KEY,
  CODEC_VERSION_METADATA_KEY,
  CODEC_VERSION,
  PAYLOAD_AAD,
} from './payload-codec.js';
// The hosted worker's codec (decode by vc-tenant, encode by the workflow's tenant).
export {
  MultiTenantPayloadCodec,
  tenantFromWorkflowId,
  workerPayloadCodec,
  type MultiTenantPayloadCodecOptions,
} from './multi-tenant-codec.js';
export {
  createCodecServerHandler,
  type CodecAuthorizer,
  type CodecOperation,
  type CodecRequestContext,
  type CodecResolver,
  type CodecServerHandler,
  type CodecServerOptions,
} from './codec-server.js';
