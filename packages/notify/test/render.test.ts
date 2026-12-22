import { describe, expect, it } from 'vitest';
import { canonicalJson, type NotificationEvent } from '@cvecatcher/contracts';
import { ADV_LOG4J, sampleAsset, sampleFinding, sampleTeam } from '@cvecatcher/contracts/fakes';
import { AI_ASSISTED_LABEL, escapeMrkdwn, renderSlackMessage, SLACK_ACTIONS_BLOCK_ID } from '../src/index.js';

function ev(over: Partial<NotificationEvent> = {}): NotificationEvent {
  return { kind: 'affected', finding: sampleFinding(undefined, undefined, { state: 'AFFECTED' }), actions: ['not_affected', 'take_it'], aiDerived: false, mentionOnCall: false, ...over };
}

describe('renderSlackMessage', () => {
  it('renders an affected finding (snapshot)', () => {
    expect(renderSlackMessage(ev(), sampleTeam())).toMatchSnapshot();
  });

  it('renders a critical KEV finding with AI label and on-call mention (snapshot)', () => {
    const log4j = sampleFinding(sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven'), ADV_LOG4J, {
      state: 'NEEDS_HUMAN',
      priority: { score: 98, tier: 'critical', factors: { cvss: 10, epss: 0.97, kev: true, internetFacing: true, environment: 'prod', direct: true, malicious: false } },
    });
    const msg = renderSlackMessage(ev({ kind: 'needs_human', finding: log4j, aiDerived: true, mentionOnCall: true }), sampleTeam('payments', { onCallSlackGroup: 'S0PAYONCALL' }));
    expect(msg).toMatchSnapshot();
    expect(msg.text.startsWith('<!subteam^S0PAYONCALL> ')).toBe(true);
    expect(JSON.stringify(msg.blocks)).toContain('<!subteam^S0PAYONCALL>');
    expect(JSON.stringify(msg.blocks)).toContain(JSON.stringify(AI_ASSISTED_LABEL).slice(1, -1));
  });

  it('renders a fixed update without buttons (snapshot)', () => {
    const msg = renderSlackMessage(ev({ kind: 'fixed', actions: [], finding: sampleFinding(undefined, undefined, { state: 'FIXED' }) }));
    expect(msg).toMatchSnapshot();
    expect(msg.blocks.some((b) => b.type === 'actions')).toBe(false);
  });

  it('shows advisory, package@version, target, tier and state', () => {
    const s = JSON.stringify(renderSlackMessage(ev(), sampleTeam()));
    for (const needle of ['CVE-2021-23337', 'lodash@4.17.20', 'acme/payments', 'High', 'Affected', 'GHSA-35jh-r3h4-6jhm']) expect(s).toContain(needle);
  });

  it('emits buttons with the agreed action_ids and the finding id as value', () => {
    const e = ev();
    const actions = renderSlackMessage(e).blocks.find((b) => b.type === 'actions');
    expect(actions).toEqual({
      type: 'actions',
      block_id: SLACK_ACTIONS_BLOCK_ID,
      elements: [
        expect.objectContaining({ type: 'button', action_id: 'vc_not_affected', value: e.finding.id }),
        expect.objectContaining({ type: 'button', action_id: 'vc_take_it', value: e.finding.id, style: 'primary' }),
      ],
    });
  });

  it('only renders the requested actions, in a fixed order', () => {
    const a = renderSlackMessage(ev({ actions: ['take_it'] })).blocks.find((b) => b.type === 'actions');
    expect(a && a.type === 'actions' && a.elements.map((x) => x.action_id)).toEqual(['vc_take_it']);
    const b = renderSlackMessage(ev({ actions: ['take_it', 'not_affected', 'take_it'] })).blocks.find((x) => x.type === 'actions');
    expect(b && b.type === 'actions' && b.elements.map((x) => x.action_id)).toEqual(['vc_not_affected', 'vc_take_it']);
  });

  it('does not label non-AI messages and does not mention without mentionOnCall or a group', () => {
    const team = sampleTeam('payments', { onCallSlackGroup: 'S0PAYONCALL' });
    expect(JSON.stringify(renderSlackMessage(ev(), team))).not.toMatch(/AI-assisted|subteam/);
    expect(JSON.stringify(renderSlackMessage(ev({ mentionOnCall: true }), sampleTeam()))).not.toContain('subteam');
  });

  it('is deterministic (byte-identical for identical input)', () => {
    const e = ev({ aiDerived: true, mentionOnCall: true });
    const t = sampleTeam('payments', { onCallSlackGroup: 'S1' });
    expect(canonicalJson(renderSlackMessage(e, t))).toBe(canonicalJson(renderSlackMessage(structuredClone(e), structuredClone(t))));
    expect(JSON.stringify(renderSlackMessage(e, t))).toBe(JSON.stringify(renderSlackMessage(e, t)));
  });

  it('escapes data so it cannot inject mentions or links', () => {
    const f = sampleFinding(undefined, undefined, { targetRef: 'evil <!channel> & <https://x|y>' });
    const s = JSON.stringify(renderSlackMessage(ev({ finding: f })));
    expect(s).not.toContain('<!channel>');
    expect(s).toContain('&lt;!channel&gt; &amp;');
    expect(escapeMrkdwn('<a&b>')).toBe('&lt;a&amp;b&gt;');
  });

  it('sanitises the on-call group id', () => {
    const msg = renderSlackMessage(ev({ mentionOnCall: true }), sampleTeam('payments', { onCallSlackGroup: 'S12>|<!here' }));
    expect(msg.text).toContain('<!subteam^S12here>');
    expect(msg.text).not.toContain('<!here');
  });

  it('contains no personal data: no CODEOWNERS rule, no assignee ref', () => {
    const f = sampleFinding(undefined, undefined, {
      owner: { teamId: 'payments', resolvedBy: 'codeowners', matchedRule: 'CODEOWNERS:* @jane-doe' },
      assigneeRef: 'pref-123',
    });
    const s = JSON.stringify(renderSlackMessage(ev({ finding: f }), sampleTeam()));
    expect(s).not.toContain('jane-doe');
    expect(s).not.toContain('pref-123');
    expect(s).not.toContain('CODEOWNERS');
  });

  it('keeps the header within Slack limits', () => {
    const f = sampleFinding(sampleAsset('x'.repeat(300), '1.0.0'));
    const header = renderSlackMessage(ev({ finding: f })).blocks[0];
    if (header?.type !== 'header') throw new Error('expected header block first');
    expect(header.text.text.length).toBeLessThanOrEqual(150);
  });
});
