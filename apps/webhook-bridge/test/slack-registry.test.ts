import { describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { RecordingTemporalGateway } from '../src/temporal.js';
import { FINDING, NOW_SEC, OTHER_TENANT_FINDING, registryRequest, setup, slackRequest, WATCHED } from './helpers.js';

const SLACK_USER = 'U0SECRETUSER';
const click = (action_id: string, value: string, team = 'TACME') => ({
  type: 'block_actions',
  team: { id: team },
  user: { id: SLACK_USER, team_id: team },
  actions: [{ action_id, value, type: 'button' }],
});

describe('POST /webhooks/slack/interactions', () => {
  it('vc_not_affected -> humanVerdict on the triage workflow with actorRef from PersonalRefStore', async () => {
    const { bridge, gateway, personalRefs, logger } = await setup();
    const res = await bridge.dispatch(slackRequest(click('vc_not_affected', FINDING.id)));
    expect(res.status).toBe(200);
    const actorRef = await personalRefs.ref(T, 'slack', SLACK_USER);
    expect(gateway.signals).toEqual([{ tenantId: T, workflowId: `triage:${FINDING.id}`, signalName: 'humanVerdict', arg: { verdict: 'not_affected', actorRef } }]);
    // The raw Slack id is stored only in the PersonalRefStore.
    expect(JSON.stringify(gateway.signals)).not.toContain(SLACK_USER);
    expect(JSON.stringify(logger.lines)).not.toContain(SLACK_USER);
  });

  it('vc_take_it -> assign on the lifecycle workflow', async () => {
    const { bridge, gateway, personalRefs } = await setup();
    await bridge.dispatch(slackRequest(click('vc_take_it', FINDING.id)));
    expect(gateway.signals).toEqual([{ tenantId: T, workflowId: `lifecycle:${FINDING.id}`, signalName: 'assign', arg: { actorRef: await personalRefs.ref(T, 'slack', SLACK_USER) } }]);
  });

  it('rejects an invalid signature and a stale timestamp with 401', async () => {
    const { bridge, gateway } = await setup();
    expect((await bridge.dispatch(slackRequest(click('vc_take_it', FINDING.id), { secret: 'nope' }))).status).toBe(401);
    const stale = await bridge.dispatch(slackRequest(click('vc_take_it', FINDING.id), { ts: NOW_SEC - 6 * 60 }));
    expect(stale).toEqual({ status: 401, body: { error: 'stale request' } });
    expect(gateway.signals).toHaveLength(0);
  });

  it('returns 404 with no signal for an unknown Slack team', async () => {
    const { bridge, gateway, personalRefs } = await setup();
    const res = await bridge.dispatch(slackRequest(click('vc_not_affected', FINDING.id, 'TUNKNOWN')));
    expect(res.status).toBe(404);
    expect(gateway.signals).toHaveLength(0);
    expect(await personalRefs.get(T, 'pr_1')).toBeNull(); // nothing was pseudonymized either
  });

  it('ignores buttons for findings of another tenant', async () => {
    const { bridge, gateway } = await setup();
    const res = await bridge.dispatch(slackRequest(click('vc_not_affected', OTHER_TENANT_FINDING)));
    expect(res.status).toBe(200);
    expect(gateway.signals).toHaveLength(0);
  });

  it('acknowledges other interaction types and actions without signalling', async () => {
    const { bridge, gateway } = await setup();
    expect((await bridge.dispatch(slackRequest({ type: 'view_submission', team: { id: 'TACME' }, user: { id: SLACK_USER } }))).status).toBe(200);
    expect((await bridge.dispatch(slackRequest(click('something_else', FINDING.id)))).status).toBe(200);
    expect(gateway.signals).toHaveLength(0);
  });

  it('treats a click on a finished workflow as a no-op', async () => {
    const { bridge } = await setup({ gateway: new RecordingTemporalGateway({ missingWorkflows: new Set([`triage:${FINDING.id}`]) }) });
    const res = await bridge.dispatch(slackRequest(click('vc_not_affected', FINDING.id)));
    expect(res.body).toEqual({ ok: true, signals: 0, notRunning: 1, started: 0 });
  });

  it('rejects a body without a payload with 400', async () => {
    const { bridge } = await setup();
    const req = slackRequest({});
    const raw = Buffer.from('foo=bar');
    const { signSlack } = await import('../src/signatures.js');
    expect((await bridge.dispatch({ ...req, rawBody: raw, headers: { ...req.headers, 'x-slack-signature': signSlack('slack-signing-secret', NOW_SEC, raw) } })).status).toBe(400);
  });
});

describe('POST /webhooks/registry', () => {
  const release = { ecosystem: 'npm', packageName: 'lodash', version: '4.17.21' };

  it('sends registryReleased to the fix-watch workflow of each finding watching the package', async () => {
    const { bridge, gateway } = await setup();
    const res = await bridge.dispatch(registryRequest(release));
    // WP-77 migration routing (the default): the tenant's package-watch daemon AND the remaining per-finding fix-watch.
    expect(res.body).toEqual({ ok: true, signals: 2, notRunning: 0, started: 0 });
    expect(gateway.signals).toContainEqual({ tenantId: T, workflowId: `fixwatch:${WATCHED.id}`, signalName: 'registryReleased', arg: { packageName: 'lodash', version: '4.17.21' } });
    expect(gateway.signals.map((x) => x.workflowId)).toContain(`packagewatch:${T}`);
  });

  it('can be scoped to one tenant; an unknown tenant is 404 with no signal', async () => {
    const { bridge, gateway } = await setup();
    expect((await bridge.dispatch(registryRequest({ ...release, tenantId: 't-beta' }))).body).toMatchObject({ signals: 0 });
    expect((await bridge.dispatch(registryRequest({ ...release, tenantId: 't-nope' }))).status).toBe(404);
    expect(gateway.signals).toHaveLength(0);
  });

  it('sends nothing for packages nobody watches', async () => {
    const { bridge, gateway } = await setup();
    await bridge.dispatch(registryRequest({ ecosystem: 'pypi', packageName: 'lodash', version: '1.0.0' }));
    expect(gateway.signals).toHaveLength(0);
  });

  it('rejects bad signatures (401) and invalid events (400)', async () => {
    const { bridge, gateway } = await setup();
    expect((await bridge.dispatch(registryRequest(release, { secret: 'nope' }))).status).toBe(401);
    expect((await bridge.dispatch(registryRequest({ ecosystem: 'cobol', packageName: 'x', version: '1' }))).status).toBe(400);
    expect((await bridge.dispatch(registryRequest({ ecosystem: 'npm', packageName: '', version: '1' }))).status).toBe(400);
    expect(gateway.signals).toHaveLength(0);
  });
});
