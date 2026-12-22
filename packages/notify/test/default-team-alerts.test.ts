import { describe, expect, it } from 'vitest';
import type { NotificationEvent } from '@cvecatcher/contracts';
import { InMemoryNotificationRefRepository, InMemoryTeamRepository, RecordingLogger, RecordingNotifier, sampleTeam, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { createNotifyActivities } from '../src/index.js';
import { finding } from './email/fixtures.js';

const logger = new RecordingLogger();
const ctx = { ...tenantContext(T), logger };
const ev = (): NotificationEvent => ({ kind: 'affected', finding: finding('f1', { tier: 'critical', kev: true }), actions: [], aiDerived: false, mentionOnCall: false });

function setup(teams: InMemoryTeamRepository) {
  const slack = new RecordingNotifier('slack');
  return { slack, acts: createNotifyActivities({ notifiers: [slack], teams, refs: new InMemoryNotificationRefRepository(), context: () => ctx }) };
}

describe('notifyOwner alert fallback', () => {
  it('an owning team that does not exist falls back to the workspace default team', async () => {
    const teams = new InMemoryTeamRepository();
    await teams.upsert(ctx, sampleTeam('everyone', { channels: { slack: '#all' }, notifyThreshold: 'low' }));
    await teams.setDefaultTeamId(ctx, 'everyone');
    const { acts, slack } = setup(teams);
    expect(await acts.notifyOwner(T, ev())).toEqual({ sent: true });
    expect(slack.posts.map((p) => p.team)).toEqual(['everyone']);
  });

  it('no default team either: nothing sent, one warning with the tenant id only', async () => {
    logger.lines.length = 0;
    const { acts, slack } = setup(new InMemoryTeamRepository());
    expect(await acts.notifyOwner(T, ev())).toEqual({ sent: false });
    expect(slack.posts).toEqual([]);
    const w = logger.lines.filter((l) => l.level === 'warn' && String(l.msg).startsWith('no team to notify'));
    expect(w).toHaveLength(1);
    expect(w[0]!.fields).toMatchObject({ tenant_id: T });
  });
});
