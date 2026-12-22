/** Hermetic world for the multi-host webhook tests: fake connection store, targets of two tenants, recorded payloads. */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { TenantId } from '@cvecatcher/contracts';
import {
  FakeGitConnectionStore,
  fixedClock,
  InMemoryFindingRepository,
  InMemoryPersonalRefStore,
  InMemoryTargetRepository,
  RecordingLogger,
  sampleAsset,
  sampleFinding,
  sampleTarget,
  tenantContext,
  T,
} from '@cvecatcher/contracts/fakes';
import { FindingRepositoryBranchLocator, contextFactory } from '../../src/lookups.js';
import { ConfigTenantRouting } from '../../src/routing.js';
import { RecordingTemporalGateway } from '../../src/temporal.js';
import type { InboundRequest } from '../../src/types.js';
import { createHostWebhookHandlers, HOST_WEBHOOK_PATHS, hostTargetLocator, type HostWebhookDeps } from '../../src/hosts/handler.js';
import { InMemoryDeliveryLog } from '../../src/hosts/routing.js';
import { signHost, type HostProvider } from '../../src/hosts/verify.js';

export const NOW = '2026-01-01T00:00:00.000Z';
export const BETA = 't-beta' as TenantId;
export const BEFORE = '1'.repeat(40);
export const AFTER = '2'.repeat(40);
export const SECRETS: Record<HostProvider, string> = {
  github: 'gh-app-secret',
  gitlab: 'gl-token-secret',
  bitbucket: 'bb-hmac-secret',
  'azure-devops': 'ado-basic-secret',
  gitea: 'gitea-hmac-secret',
};

export const FINDING = sampleFinding(sampleAsset('lodash', '4.17.20'), undefined, { state: 'PR_OPEN' });
export const MARKER = `Upgrade lodash.\n\n<!-- cvecatcher:finding=${FINDING.id} -->`;
export const BETA_MARKER = `<!-- cvecatcher:finding=finding:${BETA}|CVE-2021-23337|abc|payments -->`;

const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));

/** Recorded payload with `__BODY__` replaced by `body` (JSON-escaped). */
export function fixture(name: string, body = MARKER): string {
  return readFileSync(`${FIXTURES}${name}.json`, 'utf8').replace('"__BODY__"', JSON.stringify(body));
}

const EVENT_HEADERS: Record<HostProvider, (event: string) => Record<string, string>> = {
  github: (e) => ({ 'x-github-event': e }),
  gitlab: (e) => ({ 'x-gitlab-event': e }),
  bitbucket: (e) => ({ 'x-event-key': e }),
  'azure-devops': () => ({}),
  gitea: (e) => ({ 'x-gitea-event': e }),
};
const DELIVERY_HEADER: Partial<Record<HostProvider, string>> = {
  github: 'x-github-delivery',
  gitlab: 'x-gitlab-event-uuid',
  bitbucket: 'x-request-uuid',
  gitea: 'x-gitea-delivery',
};

let seq = 0;
export function hostRequest(
  provider: HostProvider,
  event: string,
  body: string,
  opts: { secret?: string; badSignature?: boolean; delivery?: string; headers?: Record<string, string> } = {},
): InboundRequest {
  const rawBody = Buffer.from(body);
  const secret = opts.badSignature ? 'wrong-secret' : (opts.secret ?? SECRETS[provider]);
  const sig = provider === 'gitlab' ? signHost.gitlab(secret) : provider === 'azure-devops' ? signHost['azure-devops'](secret) : signHost[provider](secret, rawBody);
  const dh = DELIVERY_HEADER[provider];
  return {
    method: 'POST',
    path: HOST_WEBHOOK_PATHS[provider],
    headers: { 'content-type': 'application/json', ...EVENT_HEADERS[provider](event), ...(dh ? { [dh]: opts.delivery ?? `d-${++seq}` } : {}), ...sig, ...opts.headers },
    rawBody,
  };
}

export async function world(opts: { extra?: Partial<HostWebhookDeps>; isDependencyFile?: (p: string) => boolean } = {}) {
  const logger = new RecordingLogger();
  const clock = fixedClock(NOW);
  const gateway = new RecordingTemporalGateway();
  const connections = new FakeGitConnectionStore();
  const a = tenantContext(T);
  const b = tenantContext(BETA, 'us');
  const base = { secretRef: 's', createdBy: 'u' };
  const conn = {
    github: await connections.create(a, { ...base, provider: 'github', auth: 'app', account: '555' }, NOW),
    gitlab: await connections.create(a, { ...base, provider: 'gitlab', auth: 'oauth', account: 'acme-group' }, NOW),
    bitbucket: await connections.create(a, { ...base, provider: 'bitbucket', auth: 'oauth', account: 'acme-ws' }, NOW),
    azure: await connections.create(a, { ...base, provider: 'azure-devops', auth: 'oauth', account: 'acmeorg' }, NOW),
    gitea: await connections.create(a, { ...base, provider: 'gitea', auth: 'token', account: 'acme', host: 'https://git.acme.example' }, NOW),
    betaGithub: await connections.create(b, { ...base, provider: 'github', auth: 'app', account: '666' }, NOW),
    betaGitlab: await connections.create(b, { ...base, provider: 'gitlab', auth: 'oauth', account: 'beta-group' }, NOW),
  };
  const targets = new InMemoryTargetRepository();
  await targets.upsert(a, sampleTarget({ id: 'tgt-gh', ref: 'acme/payments', provider: 'github', connectionId: conn.github.id }));
  await targets.upsert(a, sampleTarget({ id: 'tgt-gl', ref: 'acme-group/backend/api', provider: 'gitlab', connectionId: conn.gitlab.id }));
  await targets.upsert(a, sampleTarget({ id: 'tgt-bb', ref: 'acme-ws/api', provider: 'bitbucket', connectionId: conn.bitbucket.id }));
  await targets.upsert(a, sampleTarget({ id: 'tgt-ado', ref: 'acmeorg/Payments/api', provider: 'azure-devops', connectionId: conn.azure.id }));
  await targets.upsert(a, sampleTarget({ id: 'tgt-gitea', ref: 'acme/api', provider: 'gitea', host: 'https://git.acme.example', connectionId: conn.gitea.id }));
  // Same repo names in another tenant: must never be scanned by tenant A's events.
  await targets.upsert(b, sampleTarget({ id: 'tgt-beta-gl', tenantId: BETA, ref: 'acme-group/backend/api', provider: 'gitlab', connectionId: conn.betaGitlab.id }));
  await targets.upsert(b, sampleTarget({ id: 'tgt-beta-gh', tenantId: BETA, ref: 'acme/payments', provider: 'github', connectionId: conn.betaGithub.id }));

  const findings = new InMemoryFindingRepository(clock);
  await findings.upsert(a, FINDING);
  const fallbackRouting = new ConfigTenantRouting({ tenants: { [T]: { region: 'eu', githubInstallations: ['111'] }, [BETA]: { region: 'us' } } });
  const region = (t: TenantId) => fallbackRouting.region(t);
  const deactivated: { tenantId: string; connectionId: string; repos?: string[] }[] = [];
  const deps: HostWebhookDeps = {
    connections,
    gateway,
    targets: hostTargetLocator(targets, logger, region),
    logger,
    clock,
    secrets: { ...SECRETS },
    fallbackRouting,
    deliveries: new InMemoryDeliveryLog(),
    branchLocator: new FindingRepositoryBranchLocator(findings, contextFactory(logger, region)),
    personalRefs: new InMemoryPersonalRefStore(clock),
    connectionTargets: {
      async deactivateForConnection(ctx, connectionId) {
        deactivated.push({ tenantId: ctx.tenantId, connectionId });
        return ['tgt-gh'];
      },
      async deactivateRepos(ctx, connectionId, repos) {
        deactivated.push({ tenantId: ctx.tenantId, connectionId, repos });
        return repos;
      },
    },
    ...(opts.isDependencyFile ? { isDependencyFile: opts.isDependencyFile } : {}),
    ...opts.extra,
  };
  const handlers = createHostWebhookHandlers(deps);
  const send = (req: InboundRequest) => {
    const p = (Object.keys(HOST_WEBHOOK_PATHS) as HostProvider[]).find((k) => HOST_WEBHOOK_PATHS[k] === req.path)!;
    return handlers[p]!.handle(req);
  };
  return { deps, handlers, send, gateway, connections, targets, logger, conn, deactivated };
}
