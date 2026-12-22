/**
 * Hermetic test world: contract fakes, an in-memory Temporal double, a recorded IdP (discovery + JWKS) and a
 * loopback HTTP server. No external network, no Docker.
 */
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { findingId, workflowIds, type Finding, type FindingState, type PriorityTier } from '@cvecatcher/contracts';
import {
  ADV_LOG4J,
  ADV_LODASH,
  FakeKms,
  fixedClock,
  InMemoryAdvisoryStore,
  InMemoryAuditLog,
  InMemoryEntitlementService,
  InMemoryFindingRepository,
  InMemoryPersonalRefStore,
  InMemorySbomRepository,
  InMemorySecretStore,
  InMemoryTargetRepository,
  InMemoryTeamRepository,
  RecordingLogger,
  sampleAsset,
  sampleFinding,
  sampleTeam,
  tenantContext,
  T,
} from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { JwksClient } from '../src/auth/jwt.js';
import { OidcAuthenticator } from '../src/auth/principal.js';
import type { OidcConfig } from '../src/config.js';
import type { ApiDeps } from '../src/deps.js';
import { SecretStoreOwnershipDocumentStore } from '../src/ownership-store.js';
import type { Role } from '../src/rbac.js';
import { createApiServer } from '../src/server.js';
import { InMemoryWorkflowSignaler } from '../src/temporal.js';
import type { DuePolicyStore } from '../src/routes/settings.js';
import type { DuePolicy } from '../src/routes/reports.js';

export const ISSUER = 'https://idp.example.com/realms/acme';
export const AUDIENCE = 'cvecatcher-api';
export const NOW = '2026-11-28T12:00:00.000Z';
export const NAMESPACE = 'vc-t-acme';

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
export const SIGNING_KEY: KeyObject = rsa.privateKey;
export const OTHER_KEY: KeyObject = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
export const PUBLIC_JWK = { ...rsa.publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };

export function idpRecordings(jwks: unknown = { keys: [PUBLIC_JWK] }) {
  return {
    [`GET ${ISSUER}/.well-known/openid-configuration`]: { body: { issuer: ISSUER, jwks_uri: `${ISSUER}/protocol/openid-connect/certs` } },
    [`GET ${ISSUER}/protocol/openid-connect/certs`]: { body: jwks as object },
  };
}

export const OIDC: OidcConfig = { issuer: ISSUER, audience: [AUDIENCE], rolesClaim: 'roles', teamsClaim: 'teams', roleMap: {}, clockToleranceSec: 60 };

const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');

export function signJwt(claims: Record<string, unknown>, opts: { key?: KeyObject; kid?: string | null; alg?: string; header?: Record<string, unknown> } = {}): string {
  const header = { alg: opts.alg ?? 'RS256', typ: 'JWT', ...(opts.kid === null ? {} : { kid: opts.kid ?? 'k1' }), ...opts.header };
  const input = `${b64u(header)}.${b64u(claims)}`;
  const sig = sign('sha256', Buffer.from(input), opts.key ?? SIGNING_KEY).toString('base64url');
  return `${input}.${sig}`;
}

const nowSec = Math.floor(Date.parse(NOW) / 1000);

export function tokenFor(p: { roles?: Role[] | string[]; teams?: string[]; sub?: string; email?: string; extra?: Record<string, unknown> } = {}): string {
  return signJwt({
    iss: ISSUER,
    aud: AUDIENCE,
    sub: p.sub ?? 'user-123',
    ...(p.email !== undefined ? { email: p.email } : {}),
    iat: nowSec - 10,
    exp: nowSec + 300,
    roles: p.roles ?? ['viewer'],
    teams: p.teams ?? [],
    ...p.extra,
  });
}

export function finding(id: string, over: Partial<Finding> & { team?: string; tier?: PriorityTier; kev?: boolean } = {}): Finding {
  const asset = sampleAsset(`pkg-${id}`, '1.0.0');
  const team = over.team ?? 'payments';
  const base = sampleFinding(asset, ADV_LODASH);
  const { team: _t, tier, kev, ...rest } = over;
  return {
    ...base,
    id: findingId(T, ADV_LODASH.id, asset.id, team),
    owner: { ...base.owner, teamId: team },
    priority: { ...base.priority, tier: tier ?? base.priority.tier, factors: { ...base.priority.factors, kev: kev ?? false } },
    ...rest,
  };
}

/** In-memory due-date settings per workspace (platform-core's PgDuePolicyRepository is tested there). */
export class InMemoryDuePolicyStore implements DuePolicyStore {
  readonly byTenant = new Map<string, DuePolicy>();
  async get(ctx: { tenantId: string }): Promise<DuePolicy | null> {
    const p = this.byTenant.get(ctx.tenantId);
    return p ? { ...p } : null;
  }
  async set(ctx: { tenantId: string }, policy: DuePolicy): Promise<void> {
    this.byTenant.set(ctx.tenantId, { ...policy });
  }
}

export interface World {
  deps: ApiDeps;
  findings: InMemoryFindingRepository;
  teams: InMemoryTeamRepository;
  entitlements: InMemoryEntitlementService;
  audit: InMemoryAuditLog;
  personalRefs: InMemoryPersonalRefStore;
  workflows: InMemoryWorkflowSignaler;
  logger: RecordingLogger;
  http: RecordedHttpClient;
  targets: InMemoryTargetRepository;
  sboms: InMemorySbomRepository;
  seeded: Record<string, Finding>;
  server: Server;
  base: string;
  call(method: string, path: string, opts?: { token?: string | null; body?: unknown; raw?: string; headers?: Record<string, string> }): Promise<{ status: number; json: any; text: string; headers: Headers }>;
  close(): Promise<void>;
}

/** Seeds: payments (NEW, NEEDS_HUMAN high, AFFECTED critical+KEV with fix), platform (FIX_AVAILABLE, FIXED). */
export async function startWorld(opts: { entitlements?: string[]; deps?: Partial<ApiDeps>; startWorkflows?: boolean } = {}): Promise<World> {
  const clock = fixedClock(NOW);
  const findings = new InMemoryFindingRepository(clock);
  const teams = new InMemoryTeamRepository();
  const entitlements = new InMemoryEntitlementService();
  const audit = new InMemoryAuditLog(clock);
  const personalRefs = new InMemoryPersonalRefStore(clock);
  const workflows = new InMemoryWorkflowSignaler();
  const logger = new RecordingLogger();
  const http = new RecordedHttpClient(idpRecordings());
  const ctx = tenantContext(T);
  const advisories = new InMemoryAdvisoryStore();
  const targets = new InMemoryTargetRepository();
  const sboms = new InMemorySbomRepository();
  await advisories.upsert([ADV_LODASH, ADV_LOG4J]);

  for (const t of ['payments', 'platform']) await teams.upsert(ctx, sampleTeam(t));
  const seeded: Record<string, Finding> = {
    payNew: finding('a1', { state: 'NEW' as FindingState }),
    payHuman: finding('a2', { state: 'NEEDS_HUMAN', tier: 'high' }),
    payAffected: finding('a3', { state: 'AFFECTED', tier: 'critical', kev: true, fix: { currentVersion: '1.0.0', targetVersion: '1.0.1', bump: 'patch', fixedVersions: ['1.0.1'], remainingAdvisories: [], withinConstraint: true, foundAt: NOW } }),
    platFix: finding('b1', { team: 'platform', state: 'FIX_AVAILABLE', tier: 'medium' }),
    platFixed: finding('b2', { team: 'platform', state: 'FIXED', tier: 'low' }),
  };
  for (const f of Object.values(seeded)) {
    await findings.upsert(ctx, f);
    if (opts.startWorkflows !== false) workflows.start(workflowIds.lifecycle(f.id));
  }
  for (const p of opts.entitlements ?? ['detect']) await entitlements.grant(T, { product: p as 'detect' });

  const kms = new FakeKms();
  const deps: ApiDeps = {
    // A stub ingestor so the upload route is configured (its own behaviour is tested in uploads.test.ts).
    uploads: { ingest: async () => ({ outcome: 'stored', sbomId: 'sbom-upload', uploadId: 'up-1', sourceRevision: 'up-1', contentHash: 'h', format: null, components: 0, coverageGaps: [], detectRequested: false }) },
    tenantId: T,
    region: 'eu',
    tenantName: 'Acme',
    logger,
    clock,
    authenticator: new OidcAuthenticator({ oidc: OIDC, tenantId: T, keys: new JwksClient({ issuer: ISSUER, http, clock }), personalRefs, clock }),
    findings,
    teams,
    ownershipDocs: new SecretStoreOwnershipDocumentStore(new InMemorySecretStore()),
    entitlements,
    audit,
    personalRefs,
    workflows,
    advisories,
    targets,
    sboms,
    codec: { namespace: NAMESPACE, kms },
    corsOrigins: ['https://dashboard.acme.example'],
    duePolicies: new InMemoryDuePolicyStore(),
    ...opts.deps,
  };
  const server = createApiServer(deps);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const call: World['call'] = async (method, path, o = {}) => {
    const headers: Record<string, string> = { ...o.headers };
    if (o.token !== null) headers['authorization'] ??= `Bearer ${o.token ?? tokenFor()}`;
    let body: string | undefined;
    if (o.raw !== undefined) body = o.raw;
    else if (o.body !== undefined) {
      body = JSON.stringify(o.body);
      headers['content-type'] ??= 'application/json';
    }
    const res = await fetch(base + path, { method, headers, ...(body !== undefined ? { body } : {}) });
    const text = await res.text();
    let json: unknown = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    return { status: res.status, json, text, headers: res.headers };
  };

  return {
    deps,
    findings,
    teams,
    entitlements,
    audit,
    personalRefs,
    workflows,
    logger,
    http,
    targets,
    sboms,
    seeded,
    server,
    base,
    call,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

export const asRole = (role: Role, teams: string[] = []) => tokenFor({ roles: [role], teams, email: `${role}@acme.example` });
