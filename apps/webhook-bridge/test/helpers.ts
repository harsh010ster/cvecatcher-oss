import {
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
import { createWebhookBridge, type BridgeDeps } from '../src/app.js';
import type { PullRequestReader } from '../src/lookups.js';
import { ConfigTenantRouting } from '../src/routing.js';
import { signGitHub, signSlack } from '../src/signatures.js';
import { RecordingTemporalGateway } from '../src/temporal.js';
import type { InboundRequest } from '../src/types.js';

export const GH_SECRET = 'gh-webhook-secret';
export const SLACK_SECRET = 'slack-signing-secret';
export const REGISTRY_SECRET = 'registry-secret';
export const NOW = '2026-01-01T00:00:00.000Z';
export const NOW_SEC = Date.parse(NOW) / 1000;

export const FINDING = sampleFinding(sampleAsset('lodash', '4.17.20'), undefined, {
  state: 'PR_OPEN',
  remediation: { kind: 'pr', provider: 'github', id: '7', url: 'https://github.com/acme/payments/pull/7', branch: 'cvecatcher/lodash-4.17.21', aiAuthored: false, remediator: 'renovate' },
});
export const WATCHED = sampleFinding(sampleAsset('lodash', '4.17.19', 'npm', { location: { targetId: 'tgt-web', manifestPath: 'web/package.json', direct: true } }), undefined, { state: 'AFFECTED' });
export const OTHER_TENANT_FINDING = 'finding:t-evil|CVE-2021-23337|abc|payments';
export const MARKER = `Upgrade lodash.\n\n<!-- cvecatcher:finding=${FINDING.id} -->`;

export async function setup(opts: { gateway?: RecordingTemporalGateway; prBodies?: Record<string, string>; extra?: Partial<BridgeDeps> } = {}) {
  const logger = new RecordingLogger();
  const gateway = opts.gateway ?? new RecordingTemporalGateway();
  const routing = new ConfigTenantRouting({
    tenants: {
      [T]: { region: 'eu', githubInstallations: ['111'], slackTeams: ['TACME'] },
      't-beta': { region: 'us', githubInstallations: ['222'], slackTeams: ['TBETA'] },
    },
  });
  const personalRefs = new InMemoryPersonalRefStore(fixedClock(NOW));
  const targets = new InMemoryTargetRepository();
  await targets.upsert(tenantContext(T), sampleTarget());
  const findings = new InMemoryFindingRepository(fixedClock(NOW));
  await findings.upsert(tenantContext(T), FINDING);
  await findings.upsert(tenantContext(T), WATCHED);
  const prReads: string[] = [];
  const prReader: PullRequestReader = {
    async pullRequestBody(tenantId, repo, n) {
      prReads.push(`${tenantId} ${repo}#${n}`);
      return opts.prBodies?.[`${repo}#${n}`] ?? null;
    },
  };
  const bridge = createWebhookBridge({
    secrets: { githubWebhookSecret: GH_SECRET, slackSigningSecret: SLACK_SECRET, registrySecret: REGISTRY_SECRET },
    routing,
    gateway,
    personalRefs,
    logger,
    clock: fixedClock(NOW),
    repositories: { targets, findings },
    prReader,
    ...opts.extra,
  });
  return { bridge, gateway, logger, personalRefs, prReads, routing, targets };
}

export function githubRequest(event: string, payload: unknown, opts: { secret?: string; signature?: string } = {}): InboundRequest {
  const rawBody = Buffer.from(JSON.stringify(payload));
  return {
    method: 'POST',
    path: '/webhooks/github',
    headers: { 'x-github-event': event, 'x-github-delivery': 'd-1', 'x-hub-signature-256': opts.signature ?? signGitHub(opts.secret ?? GH_SECRET, rawBody), 'content-type': 'application/json' },
    rawBody,
  };
}

export function slackRequest(payload: unknown, opts: { secret?: string; ts?: number } = {}): InboundRequest {
  const ts = opts.ts ?? NOW_SEC;
  const rawBody = Buffer.from(new URLSearchParams({ payload: JSON.stringify(payload) }).toString());
  return {
    method: 'POST',
    path: '/webhooks/slack/interactions',
    headers: { 'x-slack-request-timestamp': String(ts), 'x-slack-signature': signSlack(opts.secret ?? SLACK_SECRET, ts, rawBody), 'content-type': 'application/x-www-form-urlencoded' },
    rawBody,
  };
}

export function registryRequest(payload: unknown, opts: { secret?: string } = {}): InboundRequest {
  const rawBody = Buffer.from(JSON.stringify(payload));
  return { method: 'POST', path: '/webhooks/registry', headers: { 'x-cvecatcher-signature-256': signGitHub(opts.secret ?? REGISTRY_SECRET, rawBody) }, rawBody };
}

export const repo = { full_name: 'acme/payments', default_branch: 'main' };
export const installation = (id = 111) => ({ id });
