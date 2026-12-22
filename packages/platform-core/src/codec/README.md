# platform-core / codec

Temporal payload encryption so the Temporal server and its database only see ciphertext.

```ts
import { TenantPayloadCodec, createCodecServerHandler } from '@cvecatcher/platform-core';

// worker / client of the tenant's namespace (one namespace per tenant)
const dataConverter = { payloadCodecs: [new TenantPayloadCodec(tenantId, kms)] };

// codec server for the Temporal UI ("Remote Codec Endpoint")
const handler = createCodecServerHandler(
  async (namespace) => { const t = await tenantForNamespace(namespace); return t ? new TenantPayloadCodec(t, kms) : null; },
  async (req, { namespace, operation }) => /* SSO + RBAC (later); deny by default */ false,
  { allowedOrigins: ['https://temporal.example.com'], logger },
);
http.createServer((req, res) => void handler(req, res)).listen(8888);
```

## Design
- **Encoded payload:** `metadata = { encoding: "binary/encrypted", "vc-tenant": tenantId, "vc-codec": "v1" }`,
  `data = Kms.encrypt(tenantId, serialize(original payload), "temporal-payload")`. The whole original payload
  (metadata and data) is encrypted, so not even the original encoding leaks.
- `serialize` is a small deterministic length-prefixed format (sorted metadata keys), so no protobuf dependency.
- **Decode** passes through payloads whose encoding is not `binary/encrypted` (Temporal convention), rejects
  payloads labelled for another tenant (`TenantIsolationError`), and the Kms AAD rejects relabelled ones.
- The codec runs in the worker/client process (data converter), never inside the workflow sandbox.
- **Codec server:** `POST …/encode` and `POST …/decode` (any path prefix) with `X-Namespace`, body
  `{ payloads: [{ metadata: {k: base64}, data: base64 }] }`. `authorize(req, { namespace, operation })` runs before
  the codec is resolved. Status codes: 400 bad request or codec failure (error details are not echoed), 403 denied,
  404 unknown path or namespace, 405 method, 413 body too large (default 4 MiB). CORS headers only for
  `allowedOrigins`. Payload contents are never logged.

## Hosted worker: one codec for every workspace
The hosted API encrypts each workspace's payloads with that workspace's key (one `TenantPayloadCodec` per tenant). The
hosted worker serves every workspace on one connection, so it uses `MultiTenantPayloadCodec`
(`workerPayloadCodec(codec, { hosted: true })`, wired in `apps/worker/src/temporal.ts`):
- **decode** picks the key from the payload's `vc-tenant`. A relabelled payload does not decrypt (the Kms key is the
  tenant's). When Temporal's `SerializationContext` names a workflow whose workspace is already known, a payload
  labelled for another workspace is refused with `TenantIsolationError` before any key is used.
- **encode** uses the workspace of the workflow that owns the payload: the one learned from its decoded payloads
  (bounded map, 50 000 workflows), else the one in its id (`tenantFromWorkflowId`: `inventory:<t>…`, `detect:<t>`,
  `planned-rescan:<t>-<time>`, `…finding:<t>|…`), else the deployment tenant (advisory sync, maintenance).
- The wire format is `TenantPayloadCodec`'s, so both sides read each other's payloads. Self-hosted keeps the
  single-tenant codec unchanged.
- New workflow-id schemes that carry a workspace must be added to `tenantFromWorkflowId` (or be started by a payload
  the worker decodes first), or the worker encrypts their payloads with the deployment key.
