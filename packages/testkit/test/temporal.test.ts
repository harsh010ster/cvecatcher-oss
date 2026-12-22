import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { findingId } from '@cvecatcher/contracts';
import { signals, queries } from '@cvecatcher/contracts/temporal';
import { buildFakeWorld, bundleWorkflows, createTestEnv, FIXTURE_NOW, resolveWorkflowsPath, testServerConfig, type TestEnv } from '../src/index.js';

const WORKFLOWS = resolveWorkflowsPath('./fixtures/workflows.ts', import.meta.url);

describe('temporal helpers (hermetic)', () => {
  it('resolves workflow paths relative to a module URL or directory', () => {
    expect(WORKFLOWS).toMatch(/packages\/testkit\/test\/fixtures\/workflows\.ts$/);
    expect(resolveWorkflowsPath('w.ts', '/tmp/x')).toBe('/tmp/x/w.ts');
    expect(resolveWorkflowsPath('/abs/w.ts', '/tmp/x')).toBe('/abs/w.ts');
  });

  it('picks the test-server executable from options or env', () => {
    const prev = process.env['TEMPORAL_TEST_SERVER_PATH'];
    try {
      delete process.env['TEMPORAL_TEST_SERVER_PATH'];
      expect(testServerConfig({ downloadDir: '/cache' })).toEqual({ executable: { type: 'cached-download', downloadDir: '/cache' } });
      expect(testServerConfig({ testServerPath: '/bin/ts' })).toEqual({ executable: { type: 'existing-path', path: '/bin/ts' } });
      process.env['TEMPORAL_TEST_SERVER_PATH'] = '/opt/temporal-test-server';
      expect(testServerConfig()).toEqual({ executable: { type: 'existing-path', path: '/opt/temporal-test-server' } });
    } finally {
      if (prev === undefined) delete process.env['TEMPORAL_TEST_SERVER_PATH'];
      else process.env['TEMPORAL_TEST_SERVER_PATH'] = prev;
    }
  });

  it('bundles TypeScript workflows that import the contracts package (".js" -> ".ts")', async () => {
    const bundle = await bundleWorkflows(WORKFLOWS);
    expect(bundle.code).toContain('humanVerdictWorkflow');
    expect(bundle.code).toContain('sixHourPollWorkflow');
    expect(bundle.code).toContain('humanVerdict'); // signal name from contracts/temporal.ts
    expect(await bundleWorkflows(WORKFLOWS)).toBe(bundle); // cached
  }, 120_000);
});

/**
 * Starts the real time-skipping test server. It is a native binary: provide it via TEMPORAL_TEST_SERVER_PATH for
 * hermetic runs, or opt in to the SDK's cached download with VC_TEMPORAL_DOWNLOAD=1.
 */
const canRunServer = !!process.env['TEMPORAL_TEST_SERVER_PATH'] || process.env['VC_TEMPORAL_DOWNLOAD'] === '1';

describe.skipIf(!canRunServer)('createTestEnv (time-skipping server)', () => {
  let env: TestEnv;
  beforeAll(async () => {
    env = await createTestEnv({ downloadDir: process.env['TEMPORAL_TEST_SERVER_DOWNLOAD_DIR'] ?? mkdtempSync(join(tmpdir(), 'vc-temporal-')) });
  }, 300_000);
  afterAll(async () => { await env?.teardown(); });

  it('skips the 7-day human-verdict wait and the 6h poll timer with fake-world activities', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const t = w.tenantId;
    const [c] = await w.activities.matchTarget(t, 'tgt-node-lodash', 'all');
    const id = findingId(t, c!.advisoryId, c!.asset.id, 'checkout');
    await w.activities.upsertFinding(t, { id, tenantId: t, advisoryId: c!.advisoryId, aliases: [], asset: c!.asset, targetRef: 'acme/checkout-mailer', owner: { teamId: 'checkout', resolvedBy: 'codeowners', matchedRule: '*' }, state: 'NEW', priority: await w.activities.scoreCandidate(t, c!), createdAt: FIXTURE_NOW, updatedAt: FIXTURE_NOW });

    await env.runWorker({ workflowsPath: WORKFLOWS, activities: w.activities }, async (taskQueue) => {
      const timeout = await env.client.workflow.execute('humanVerdictWorkflow', { taskQueue, workflowId: `hv-timeout-${Date.now()}`, args: [t, id] });
      expect(timeout).toBe('timeout');

      const h = await env.client.workflow.start('humanVerdictWorkflow', { taskQueue, workflowId: `hv-${Date.now()}`, args: [t, id] });
      await h.signal(signals.humanVerdict, { verdict: 'not_affected', actorRef: 'pr_1' });
      expect(await h.result()).toBe('CVE-2021-23337:not_affected');
      expect(await h.query(queries.state)).toBe('NOT_AFFECTED');

      const poll: { polls: number; target: string | null; elapsedMs: number } = await env.client.workflow.execute('sixHourPollWorkflow', { taskQueue, workflowId: `poll-${Date.now()}`, args: [t, id, FIXTURE_NOW, 2] });
      expect(poll).toMatchObject({ polls: 3, target: '4.17.21' });
      expect(poll.elapsedMs).toBeGreaterThanOrEqual(12 * 3600 * 1000); // two 6h timers, skipped in well under a minute
    });
    expect(w.activityCalls.filter((x) => x.name === 'getFinding')).toHaveLength(2);
  }, 300_000);
});
