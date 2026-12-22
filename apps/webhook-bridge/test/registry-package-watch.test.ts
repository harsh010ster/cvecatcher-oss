/**
 * Registry release events reach the tenant's package-watch daemon ONCE per (tenant, package) instead of one
 * registryReleased per finding; the per-finding path stays available behind the routing flag for running fix-watches.
 */
import { describe, expect, it } from 'vitest';
import type { Finding } from '@cvecatcher/contracts';
import { InMemoryFindingRepository, RecordingLogger, sampleAsset, sampleFinding, T, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  LEGACY_REGISTRY_ROUTING,
  MIGRATION_REGISTRY_ROUTING,
  PACKAGE_WATCH_REGISTRY_ROUTING,
  RegistryWebhookHandler,
  type RegistryRoutingMode,
} from '../src/registry.js';
import { FindingRepositoryWatchLocator } from '../src/lookups.js';
import { ConfigTenantRouting } from '../src/routing.js';
import { RecordingTemporalGateway } from '../src/temporal.js';
import { REGISTRY_SECRET, registryRequest } from './helpers.js';

/** 25 open findings on lodash for t-acme (one FIX_AVAILABLE), 3 on lodash for t-beta, one on express. */
async function world(mode: RegistryRoutingMode | undefined, gateway = new RecordingTemporalGateway()) {
  const findings = new InMemoryFindingRepository();
  const add = async (tenantId: string, i: number, name: string, state: Finding['state'] = 'AFFECTED') => {
    const asset = { ...sampleAsset(name, '4.17.19', 'npm', { location: { targetId: `tgt-${i}`, manifestPath: 'package.json', direct: true } }), tenantId };
    const f = sampleFinding(asset, undefined, { state, tenantId });
    await findings.upsert(tenantContext(tenantId), { ...f, id: `finding:${tenantId}|${name}|${i}` });
  };
  for (let i = 0; i < 25; i++) await add(T, i, 'lodash', i === 0 ? 'FIX_AVAILABLE' : 'AFFECTED');
  for (let i = 0; i < 3; i++) await add('t-beta', i, 'lodash');
  await add(T, 99, 'express');
  const routing = new ConfigTenantRouting({ tenants: { [T]: { region: 'eu' }, 't-beta': { region: 'us' }, 't-idle': { region: 'eu' } } });
  const handler = new RegistryWebhookHandler({
    secret: REGISTRY_SECRET, routing, gateway, logger: new RecordingLogger(),
    watches: new FindingRepositoryWatchLocator(findings, async (t) => tenantContext(t)),
    ...(mode ? { packageWatch: mode } : {}),
  });
  return { handler, gateway };
}

const release = { ecosystem: 'npm', packageName: 'lodash', version: '4.17.21' };
const daemonSignal = (tenantId: string) => ({
  tenantId, workflowId: `packagewatch:${tenantId}`, signalName: 'packagesReleased',
  arg: { packages: [{ ecosystem: 'npm', packageName: 'lodash', version: '4.17.21' }] },
});

describe('registry webhook -> package-watch daemon', () => {
  it('signals each watching tenant\'s daemon once per package, not once per finding', async () => {
    const { handler, gateway } = await world(PACKAGE_WATCH_REGISTRY_ROUTING);
    const res = await handler.handle(registryRequest(release));
    expect(res.body).toEqual({ ok: true, signals: 2, notRunning: 0, started: 0 });
    expect(gateway.signals).toEqual([daemonSignal(T), daemonSignal('t-beta')]);
    expect(gateway.signals.some((s) => s.signalName === 'registryReleased')).toBe(false);
  });

  it('starts the daemon with the package pending when it is not running', async () => {
    const gw = new RecordingTemporalGateway({ missingWorkflows: new Set([`packagewatch:${T}`]) });
    const { handler, gateway } = await world(PACKAGE_WATCH_REGISTRY_ROUTING, gw);
    const res = await handler.handle(registryRequest({ ...release, tenantId: T }));
    expect(res.body).toEqual({ ok: true, signals: 0, notRunning: 0, started: 1 });
    expect(gateway.starts).toEqual([{
      tenantId: T, workflowType: 'packageWatchWorkflow', workflowId: `packagewatch:${T}`, taskQueue: 'vc-watch',
      args: [{ tenantId: T, pending: [{ ecosystem: 'npm', packageName: 'lodash' }] }],
    }]);
  });

  it('a concurrent start that won the race is signalled instead', async () => {
    const gw = new RecordingTemporalGateway({ missingWorkflows: new Set([`packagewatch:${T}`]) });
    await gw.start(T, { workflowType: 'packageWatchWorkflow', workflowId: `packagewatch:${T}`, taskQueue: 'vc-watch', args: [] });
    const { handler } = await world(PACKAGE_WATCH_REGISTRY_ROUTING, gw);
    expect((await handler.handle(registryRequest({ ...release, tenantId: T }))).body).toMatchObject({ started: 0 });
    expect(gw.starts).toHaveLength(1);
  });

  it('tenants without a watching finding get nothing', async () => {
    const { handler, gateway } = await world(PACKAGE_WATCH_REGISTRY_ROUTING);
    await handler.handle(registryRequest({ ecosystem: 'npm', packageName: 'left-pad', version: '1.3.0' }));
    await handler.handle(registryRequest({ ...release, tenantId: 't-idle' }));
    expect(gateway.signals).toEqual([]);
    expect(gateway.starts).toEqual([]);
  });

  it('migration mode: the daemon AND the still-running fix-watches (one per finding)', async () => {
    const { handler, gateway } = await world(MIGRATION_REGISTRY_ROUTING);
    const res = await handler.handle(registryRequest({ ...release, tenantId: T }));
    expect(res.body).toEqual({ ok: true, signals: 26, notRunning: 0, started: 0 });
    expect(gateway.signals[0]).toEqual(daemonSignal(T));
    expect(gateway.signals.slice(1).every((s) => s.signalName === 'registryReleased' && s.workflowId.startsWith('fixwatch:'))).toBe(true);
  });

  it('default (no option) keeps the pre-WP-77 per-finding path', async () => {
    expect(LEGACY_REGISTRY_ROUTING).toEqual({ daemon: false, legacyFixWatch: true });
    const { handler, gateway } = await world(undefined);
    await handler.handle(registryRequest({ ...release, tenantId: 't-beta' }));
    expect(gateway.signals.map((s) => s.workflowId)).toEqual(['fixwatch:finding:t-beta|lodash|0', 'fixwatch:finding:t-beta|lodash|1', 'fixwatch:finding:t-beta|lodash|2']);
  });
});
