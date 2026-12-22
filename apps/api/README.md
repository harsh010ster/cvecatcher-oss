# @cvecatcher/api

The control surface used by customers and the dashboard (`apps/web`): findings, human verdicts, teams and
ownership.yaml, entitlements, compliance evidence, GDPR requests and the Temporal codec server. Governance is
built in: SSO (OIDC) on every route, RBAC per route, an audit event for every mutation, and no personal data or
tokens in logs.

```sh
VC_COMPONENT=api VC_TENANT_ID=t-acme VC_REGION=eu DATABASE_URL=postgres://… VC_KMS_MODE=local VC_KMS_LOCAL_MASTER_KEY=… \
VC_TEMPORAL_ADDRESS=temporal:7233 VC_TEMPORAL_NAMESPACE=vc-t-acme PORT=8080 \
VC_OIDC_ISSUER=https://idp.acme.example/realms/acme VC_OIDC_AUDIENCE=cvecatcher-api \
node --import tsx src/main.ts
```

```ts
import { createApiServer, type ApiDeps } from '@cvecatcher/api';
createApiServer(deps /* fakes in tests, Pg* stores in main.ts */).listen(8080);
```

## Configuration
Deployment settings come from `parseDeploymentConfig` (platform-core). API-only settings (`parseApiConfig`):

| Variable | Default | Meaning |
|---|---|---|
| `VC_OIDC_ISSUER` | required | Issuer URL (https). The JWKS is discovered from `/.well-known/openid-configuration`. |
| `VC_OIDC_AUDIENCE` | required | Accepted `aud` values (comma-separated). |
| `VC_OIDC_JWKS_URL` | discovered | Explicit JWKS URL (https). |
| `VC_OIDC_ROLES_CLAIM` | `roles` | Claim with role names; dotted paths work (`realm_access.roles`). |
| `VC_OIDC_TEAMS_CLAIM` | `teams` | Claim with the caller's team ids (`@org/payments` becomes `payments`). |
| `VC_OIDC_ROLE_MAP` | `{}` | JSON map from IdP groups to roles, e.g. `{"sec-team":["security-admin"]}`. |
| `VC_OIDC_TENANT_CLAIM` | unset | If set, the claim must equal `VC_TENANT_ID` (shared IdPs). |
| `VC_OIDC_CLOCK_TOLERANCE_SEC` | `60` | Allowed clock skew for `exp`/`nbf`/`iat`. |
| `VC_API_CORS_ORIGINS` | none | Browser origins allowed for `/v1` and `/codec` (dashboard, Temporal UI). |
| `VC_API_MAX_BODY_BYTES` | 1 MiB | Request body limit. |

## Endpoints

| Route | Permission | Notes |
|---|---|---|
| `GET /healthz`, `GET /readyz` | none | `readyz` checks database, Temporal and the IdP's JWKS. |
| `GET /v1/me` | any role | Roles, permissions, teams and finding scope of the caller. |
| `GET /v1/findings?state=&team=&priority=&limit=&cursor=` | findings.read | Filters accept comma lists; keyset pagination with an opaque cursor. Items carry `aiDerived`. |
| `GET /v1/findings/counts` | findings.read | `byState`, `byPriority`, `byTeam`, `kev`, `total` (same filters). |
| `GET /v1/findings/:id` | findings.read | Out-of-scope findings answer 404. |
| `POST /v1/findings/:id/verdict` | findings.write | `{ verdict: affected \| not_affected, justification?, note? }` → `humanVerdict` signal (202). |
| `POST /v1/findings/:id/assign` | findings.write | Self-assignment ("Take it") → `assign` signal (202). |
| `GET /v1/teams`, `GET /v1/teams/:id` | teams.read | |
| `PUT /v1/teams/:id` | teams.write | Create (201) or replace (200) a team. |
| `GET /v1/ownership` | teams.read | The uploaded ownership.yaml. |
| `PUT /v1/ownership` | teams.write | YAML body (or JSON `{ yaml }`), validated with `loadOwnershipConfig`, then `syncTeamsFromConfig`. |
| `GET /v1/entitlements` | entitlements.read | Stored entitlements plus the products active now. |
| `PUT /v1/entitlements` | entitlements.write | Desired full set. Products whose active status changes are signalled (`entitlementChanged`) to every open finding's lifecycle workflow. |
| `GET /v1/comply/vex?format=openvex\|cyclonedx` | comply.read + entitlement `comply` | Deterministic (canonical JSON). |
| `GET /v1/comply/sbom-attestation?targetId=\|sbomId=` | comply.read + `comply` | in-toto statement (unsigned). |
| `GET /v1/comply/cra?findingId=&awareAt=&memberStates=…` | comply.read + `comply` | CRA Art. 14 assessment and draft. Manufacturer/product come from the query or `craDefaults`. |
| `GET /v1/comply/audit-export` | audit.export + `comply` | JSONL with `X-Audit-Head-Hash`, `X-Audit-Chain-Ok`. The export is itself audited. |
| `GET /v1/privacy/export?ref=pr_…` | privacy.read | GDPR access: ref metadata, external id, audit events, findings that reference the person. |
| `POST /v1/privacy/erase` `{ ref }` | privacy.erase | GDPR erasure via `PersonalRefStore.erase`; returns the audit-chain verification. |
| `POST /codec/encode`, `POST /codec/decode` | codec.use | platform-core `createCodecServerHandler`, tenant namespace only, every use audited. |

## RBAC

| Permission | viewer | team-owner | security-admin | tenant-admin |
|---|:-:|:-:|:-:|:-:|
| findings.read | ✓ (tenant) | ✓ (own teams) | ✓ | ✓ |
| findings.write | | ✓ (own teams) | ✓ | |
| teams.read | ✓ | ✓ | ✓ | ✓ |
| teams.write | | | | ✓ |
| entitlements.read / write | | | | ✓ |
| comply.read, audit.export | | | ✓ | ✓ |
| privacy.read / erase | | | | ✓ |
| codec.use | | | ✓ | |
| workspace.read | ✓ | ✓ | ✓ | ✓ |

`test/rbac-matrix.test.ts` holds this table written out by hand and checks it against `rbac.ts` and live HTTP calls
for every route and role.

## Design decisions
- **No framework.** `node:http` plus a 100-line router. Every route must name a permission. A mutating route that
  does not call `ctx.audit()` fails closed with 500, so an unaudited mutation cannot ship silently.
- **JWT verification with `node:crypto`.** Only asymmetric algorithms are accepted (RS/PS/ES/EdDSA). `none`, HMAC and
  `oct` keys are rejected, which rules out algorithm confusion. The JWKS is cached for 10 minutes. An unknown `kid`
  triggers at most one refetch per 30 s, which handles key rotation without letting attackers hammer the IdP.
  IdP calls go through the injected `HttpClient`, so tests use `RecordedHttpClient`.
- **Scope.** `team-owner` alone is limited to the teams in its token. viewer, security-admin and tenant-admin read
  tenant-wide. Acting on a finding needs security-admin or team-owner of *that* team, even if a viewer role widens
  reads. Out-of-scope findings answer 404, not 403, so ids cannot be probed.
- **People are pseudonymous.** The caller becomes a `PersonalRefStore` ref (provider `email`, keyed by the verified
  email or `oidc:<issuer>#<sub>`). The ref is minted only when needed: mutations and audit. Workflow signals and
  audit events carry only that ref. Verdict notes are free text, so the audit trail records `hasNote`, never the text.
- **Temporal.** The API only *signals* lifecycle workflows (`humanVerdict`, `assign`, `entitlementChanged`) through
  `WorkflowSignaler`. The real client encrypts payloads with `TenantPayloadCodec`. A workflow that is not running
  gives 409 for a single finding, and is counted (`notRunning`) for entitlement fan-out. Tests use
  `InMemoryWorkflowSignaler`.
- **Verdict requests are validated against the state machine** (`canTransition`) before signalling. The workflow
  still owns the transition. `not_affected` needs a justification or a note, because OpenVEX requires one.
- **Logs** carry the route pattern, status, duration and request id, never raw paths, query strings, headers,
  tokens or error messages. All lines also pass through the `JsonLogger` scrubber in production.
- **Migrations are run by apps/worker.** The API does not migrate, so there is one migrator per deployment.

## Contract-change requests / TODOs
- `PersonalRefProvider` has no `oidc` value. OIDC subjects without an email are stored as `email` with an `oidc:` prefix.
- No tenant-config store: ownership.yaml is kept in the `SecretStore` under `ownership.yaml`
  (`SecretStoreOwnershipDocumentStore`).
- `FindingRepository` has no team/priority filters or filtered counts. The API pages `listByState` and filters in memory.
- The personal-refs pepper location is not in any contract. The API uses secret `governance.personal_ref_pepper`
  (created on first start), and apps/worker must use the same one.
- The `VC_OIDC_*` / `VC_API_*` variables should be added to `parseDeploymentConfig` and the Helm chart.
- `countFixable` is a local stand-in in `src/products.ts` until `@cvecatcher/watch` is merged.

## Hosted mode

`VC_HOSTED=1` starts the hosted product (sign-in, workspaces, Git connections, billing, email). Every variable and the start-up wiring: [src/hosted/README.md](src/hosted/README.md).
