/**
 * `NotifyActivities` implementation (Temporal activity; may do I/O).
 *
 * notifyOwner(tenantId, event):
 *   1. resolves the owning team (finding.owner.teamId; falls back to the tenant's default team),
 *   2. for every registered notifier the team has a channel for:
 *        - a MessageRef is stored for (finding, provider)  -> update that message in place,
 *        - otherwise, if the event passes the team policy   -> post a new message and store its ref,
 *        - otherwise                                        -> no-op,
 *   3. returns { sent: true } if anything was posted or updated.
 *
 * Retry safety: the ref is stored right after each post, so a Temporal retry after a partial failure
 * updates the already-posted message instead of posting a duplicate.
 */
import type {
  ActivityContextFactory, FactoryRegistry, NotificationEvent, NotificationRefRepository, Notifier, NotifierKey, WorkspaceLimits, PriorityTier, Team,
  TeamChannels, TeamRepository, TenantContext, TenantId,
} from '@cvecatcher/contracts';
import type { NotifyActivities } from '@cvecatcher/contracts/temporal';

const TIER_RANK: Readonly<Record<PriorityTier, number>> = { low: 0, medium: 1, high: 2, critical: 3 };

/** True when `tier` is at or above `threshold`. */
export function meetsThreshold(tier: PriorityTier, threshold: PriorityTier): boolean {
  return TIER_RANK[tier] >= TIER_RANK[threshold];
}

/**
 * Whether an event may create a NEW message for the team:
 * - affected / digest: priority tier >= team.notifyThreshold
 * - needs_human, awaiting_review: always (a human has to act)
 * - state_changed, fixed: never on their own; they only update an existing message.
 */
export function shouldPost(event: NotificationEvent, team: Team): boolean {
  switch (event.kind) {
    case 'needs_human':
    case 'awaiting_review':
      return true;
    case 'affected':
    case 'digest':
      return meetsThreshold(event.finding.priority.tier, team.notifyThreshold);
    case 'state_changed':
    case 'fixed':
      return false;
  }
}

/**
 * Which alerts a workspace gets. The ONE place alerts are gated: notifyOwner (every alert, including the daily check's,
 * goes through it) applies it to each event.
 * - cadence: 'instant': the urgent rule decides what alerts right away ('exploited-only' for callers that ask for it).
 * - fixReleased: fix-released alerts, with the Watch product only.
 * - chat: Slack / Teams notifications (WorkspaceLimits.slack).
 */
export interface AlertPolicy {
  cadence: NonNullable<NotificationEvent['alertCadence']>;
  chat: boolean;
  /**
   * Fix-released e-mail (a finding with an alert already sent gets a fix). Part of Watch; without it the fix shows in
   * the weekly summary. Absent = on. Gated here because the e-mail notifier's own gate keys on cadence.
   */
  fixReleased?: boolean;
}

/** Everything on: deployments without limits. */
export const UNRESTRICTED_ALERTS: AlertPolicy = { cadence: 'instant', chat: true };

export function alertPolicyFor(limits: Pick<WorkspaceLimits, 'entitlements' | 'slack'>): AlertPolicy {
  return { cadence: 'instant', chat: limits.slack, fixReleased: limits.entitlements.includes('watch') };
}

/** Chat notifiers (posting to a channel), gated by AlertPolicy.chat. */
const CHAT_NOTIFIERS: ReadonlySet<NotifierKey> = new Set<NotifierKey>(['slack', 'msteams']);

/** Maps a notifier key to the team channel it posts to. */
const CHANNEL_FOR: Readonly<Record<NotifierKey, keyof TeamChannels | null>> = {
  slack: 'slack', jira: 'jira', linear: 'linear', msteams: 'msteams', servicenow: 'servicenow', pagerduty: 'pagerduty', email: 'email',
};

export interface NotifyActivityDeps {
  notifiers: FactoryRegistry<NotifierKey, Notifier> | readonly Notifier[];
  teams: TeamRepository;
  refs: NotificationRefRepository;
  /** Builds the TenantContext for an activity call (contracts v0.2 ActivityContextFactory, wired in apps/worker). */
  context: ActivityContextFactory | ((tenantId: TenantId) => TenantContext);
  /**
   * The workspace's alert policy (`alertPolicyFor(await limits.limits(tenantId))`). Absent: everything
   * on (UNRESTRICTED_ALERTS). A failure throws, so Temporal retries the activity rather than alerting on a guess.
   */
  alertPolicy?: (ctx: TenantContext) => Promise<AlertPolicy>;
}

export function createNotifyActivities(deps: NotifyActivityDeps): NotifyActivities {
  const notifiers: readonly Notifier[] = Array.isArray(deps.notifiers)
    ? (deps.notifiers as readonly Notifier[])
    : (deps.notifiers as FactoryRegistry<NotifierKey, Notifier>).list();

  async function resolveTeam(ctx: TenantContext, teamId: string): Promise<Team | null> {
    const team = await deps.teams.get(ctx, teamId);
    if (team) return team;
    const fallbackId = await deps.teams.defaultTeamId(ctx);
    ctx.logger.warn('owning team not found; using default team', { team_id: teamId, default_team_id: fallbackId });
    return fallbackId === teamId ? null : deps.teams.get(ctx, fallbackId);
  }

  return {
    async notifyOwner(tenantId: TenantId, incoming: NotificationEvent): Promise<{ sent: boolean }> {
      const ctx = await deps.context(tenantId);
      const policy = deps.alertPolicy ? await deps.alertPolicy(ctx) : UNRESTRICTED_ALERTS;
      const event: NotificationEvent = { ...incoming, alertCadence: policy.cadence };
      const f = event.finding;
      if (f.tenantId !== tenantId) throw new Error('notifyOwner: finding belongs to a different tenant');
      const log = ctx.logger.child({ finding_id: f.id, kind: event.kind });

      const team = await resolveTeam(ctx, f.owner.teamId);
      if (!team) {
        // Neither the owning team nor a default team exists: nothing can be sent. Tenant id only (no counter exists here).
        log.warn('no team to notify: workspace has no default team', { tenant_id: tenantId });
        return { sent: false };
      }

      let sent = false;
      for (const notifier of notifiers) {
        const channelKey = CHANNEL_FOR[notifier.key];
        if (!channelKey || !team.channels[channelKey]) continue;
        if (!policy.chat && CHAT_NOTIFIERS.has(notifier.key)) {
          log.debug('notification skipped: chat notifications are switched off by the limits', { provider: notifier.key, team_id: team.id });
          continue;
        }

        const existing = await deps.refs.get(ctx, f.id, notifier.key);
        if (existing && policy.fixReleased === false && notifier.key === 'email' && existing.id.startsWith('alert:') && f.state === 'FIX_AVAILABLE' && f.fix) {
          log.debug('fix-released alert skipped: switched off by the limits', { provider: notifier.key, team_id: team.id });
          continue;
        }
        if (existing) {
          await notifier.update(ctx, existing, event);
          log.info('notification updated', { provider: notifier.key, team_id: team.id });
          sent = true;
        } else if (shouldPost(event, team)) {
          const ref = await notifier.notify(ctx, team, event);
          await deps.refs.put(ctx, f.id, ref);
          log.info('notification posted', { provider: notifier.key, team_id: team.id });
          sent = true;
        } else {
          log.debug('notification skipped by team policy', { provider: notifier.key, team_id: team.id, threshold: team.notifyThreshold, tier: f.priority.tier });
        }
      }
      return { sent };
    },
  };
}
