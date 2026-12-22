/**
 * The hosted webhook-bridge pieces (apps/webhook-bridge/src/main.ts) that apps/api relies on: the shared target
 * deactivation list and tenant routing over Git connections. (The bridge's own test directory is outside this WP.)
 */
import { describe, expect, it } from 'vitest';
import type { Target } from '@cvecatcher/contracts';
import { FakeGitConnectionStore, InMemorySecretStore, InMemoryTargetRepository, InMemoryTenantRepository, tenantContext } from '@cvecatcher/contracts/fakes';
import { connectionWebhookSecretName, DbTenantRouting, HOST_SECRET_ENV } from '../../webhook-bridge/src/main.js';
import { TargetRepositoryConnectionTargets } from '../../webhook-bridge/src/hosts/index.js';
import { TargetRepositoryRepoTargets } from '../src/routes/repos.js';

const t = (id: string, ref: string, connectionId: string): Target => ({ id, tenantId: 't-acme', kind: 'repo', ref, internetFacing: false, environment: 'prod', provider: 'github', connectionId });

describe('hosted webhook-bridge', () => {
  // Both sides use Target.active (contracts v0.9); the SecretStore list classes are gone.
  it('removed installations/repos deactivate targets in the list the API reads', async () => {
    const targets = new InMemoryTargetRepository();
    const secrets = new InMemorySecretStore();
    const ctx = tenantContext('t-acme');
    for (const x of [t('r1', 'acme/api', 'c1'), t('r2', 'acme/web', 'c1'), t('r3', 'acme/other', 'c2')]) await targets.upsert(ctx, x);
    const bridge = new TargetRepositoryConnectionTargets(targets);
    expect(await bridge.deactivateRepos(ctx, 'c1', ['ACME/web'])).toEqual(['r2']);
    expect(await bridge.deactivateForConnection(ctx, 'c1')).toEqual(['r1']);
    expect(await bridge.deactivateForConnection(ctx, 'c1')).toEqual([]);
    const api = new TargetRepositoryRepoTargets(targets);
    expect((await api.list(ctx)).map((x) => x.id)).toEqual(['r3']);
    expect((await targets.list(ctx)).map((x) => x.id)).toEqual(['r3']); // the worker reads the same flag
    expect(await secrets.get('t-acme', 'repos.deactivated_targets')).toBeNull();
  });

  it('routes GitHub installations through connections, regions through tenants', async () => {
    const connections = new FakeGitConnectionStore();
    await connections.create(tenantContext('t-acme'), { provider: 'github', auth: 'app', account: '4242', secretRef: 'git-connection/github/x', createdBy: 'pr_1' }, '2026-11-29T00:00:00Z');
    const tenants = new InMemoryTenantRepository();
    await tenants.upsert({ id: 't-acme', name: 'Acme', region: 'us', entitlements: [], aiProvider: 'disabled', aiTokenBudget: 0, retention: { findingsDays: 730, sbomVersionsKept: 10, appLogsDays: 30, auditLogDays: 365 }, createdAt: '2026-11-29T00:00:00Z' });
    const routing = new DbTenantRouting(connections, tenants);
    expect(await routing.tenantForGitHubInstallation('4242')).toBe('t-acme');
    expect(await routing.tenantForGitHubInstallation('1')).toBeNull();
    expect(await routing.region('t-acme')).toBe('us');
    expect(await routing.installationId('t-acme')).toBe('4242');
    expect(await routing.tenantForSlackTeam('T1')).toBeNull();
  });

  it('names', () => {
    expect(connectionWebhookSecretName('git-connection/gitlab/abc')).toBe('git-connection/gitlab/abc.webhook');
    expect(HOST_SECRET_ENV['azure-devops']).toBe('VC_WEBHOOK_SECRET_AZURE_DEVOPS');
  });
});
