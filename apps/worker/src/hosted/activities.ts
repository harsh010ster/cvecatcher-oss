/**
 * Activities of the hosted queue: per-workspace products and schedules, rescan
 * targets, weekly digest per team.
 */
import type {
  ActivityContextFactory, Finding, FindingRepository, FindingState, Logger, Mailer, LimitGuard, Region, Suppression, TargetRepository,
  TeamRepository, TenantContext, TenantId, TenantRepository, TriageStore,
} from '@cvecatcher/contracts';
import { ensureDefaultTeam } from '@cvecatcher/ownership';
import { buildDigest, sendWeeklyDigest, type EmailConsent, type EmailLinks, type ReleasedFix, type TeamMemberDirectory } from '@cvecatcher/notify';
import { ensureSchedules, type ScheduleGateway } from '../schedules.js';
import type { HostedActivities, ReconcileResult, TelemetryPruneResult } from './constants.js';
import { digestPeriod, hostedTenantSchedules } from './schedules.js';

/** The part of @cvecatcher/limits' LimitsService the worker uses. */
export interface HostedLimits extends Pick<LimitGuard, 'limits'> {
  /** Grants products the workspace does not have yet (a failed sign-up hook, or a newer VC_LIMITS). */
  grantProducts(tenantId: TenantId): Promise<void>;
}

export interface HostedDigestDeps {
  mailer: Mailer;
  members: TeamMemberDirectory;
  links: EmailLinks;
  /** Only members who opted in get the digest. */
  consent: EmailConsent;
}

export interface HostedActivityDeps {
  tenants: TenantRepository;
  context: ActivityContextFactory;
  /** Region this worker serves: other regions' workspaces are left to their own workers. */
  region: Region;
  /** Tenants with static schedules (the deployment tenant): not reconciled here. */
  excludeTenantIds: readonly TenantId[];
  limits: HostedLimits;
  targets: TargetRepository;
  findings: FindingRepository;
  teams: TeamRepository;
  triage?: TriageStore;
  /** Bound once Temporal is connected (main.ts). */
  schedules(): ScheduleGateway;
  /** Absent = no mailer configured: no digest schedules, no digest. */
  digest?: HostedDigestDeps;
  /**
   * contracts v0.13 (pricing 2026-12-02): re-checks each repo's visibility with its Git host before a scheduled rescan
   * (inventory syncRepoVisibility), so a repo made public or private is counted against the right limit. Absent: skipped.
   */
  repoVisibility?: (ctx: TenantContext) => Promise<{ changed: number }>;
  /** Product-telemetry retention (apps/worker telemetry createTelemetryRetentionActivity). */
  pruneTelemetry?: () => Promise<TelemetryPruneResult>;
  logger: Logger;
}

const ALL_STATES: FindingState[] = ['NEW', 'NOT_AFFECTED', 'AFFECTED', 'NEEDS_HUMAN', 'FIX_AVAILABLE', 'PR_OPEN', 'AUTO_MERGED', 'AWAITING_REVIEW', 'FIXED'];
const MAX_DIGEST_FINDINGS = 20_000;

export function createHostedActivities(d: HostedActivityDeps): HostedActivities {
  const workspaces = async (): Promise<TenantId[]> => {
    const exclude = new Set(d.excludeTenantIds);
    return (await d.tenants.list()).filter((t) => t.region === d.region && !exclude.has(t.id)).map((t) => t.id).sort();
  };

  return {
    async hostedReconcileSchedules(): Promise<ReconcileResult> {
      const out: ReconcileResult = { tenants: 0, created: 0, updated: 0, unchanged: 0, failed: 0 };
      const gateway = d.schedules();
      let teamsCreated = 0;
      let teamsFailed = 0;
      for (const tenantId of await workspaces()) {
        out.tenants++;
        // WP-137 backfill: every workspace has a default team (idempotent). Never blocks the schedules.
        try {
          if (await ensureDefaultTeam(await d.context(tenantId), d.teams)) teamsCreated++;
        } catch (e) {
          teamsFailed++;
          d.logger.warn('default team not ensured', { tenant_id: tenantId, error: e instanceof Error ? e.name : 'unknown' });
        }
        try {
          await d.limits.grantProducts(tenantId);
          const limits = await d.limits.limits(tenantId);
          const defs = hostedTenantSchedules({ tenantId, rescanIntervalMinutes: limits.rescanIntervalMinutes, digest: !!d.digest });
          const r = await ensureSchedules(gateway, defs, d.logger.child({ tenant_id: tenantId }));
          for (const o of Object.values(r)) out[o]++;
        } catch (e) {
          out.failed++;
          d.logger.warn('workspace schedules not reconciled', { tenant_id: tenantId, error: e instanceof Error ? e.name : 'unknown' });
        }
      }
      d.logger.info('workspace schedules reconciled', { ...out });
      d.logger.info('default teams backfilled', { created: teamsCreated, failed: teamsFailed });
      return out;
    },

    async hostedRescanTargets(tenantId) {
      const ctx = await d.context(tenantId);
      if (d.repoVisibility) {
        // Never blocks the rescan: on failure the stored visibility (unknown = private) stays.
        try {
          await d.repoVisibility(ctx);
        } catch (e) {
          ctx.logger.warn('repository visibility not re-checked', { error: e instanceof Error ? e.name : 'unknown' });
        }
      }
      const targetIds = (await d.targets.list(ctx)).filter((t) => t.tenantId === tenantId).map((t) => t.id).sort();
      ctx.logger.info('planned rescan', { targets: targetIds.length });
      return { targetIds };
    },

    async hostedPruneTelemetry(): Promise<TelemetryPruneResult> {
      if (!d.pruneTelemetry) {
        d.logger.warn('product telemetry retention is not configured');
        return { events: 0, feedback: 0, texts: 0 };
      }
      return d.pruneTelemetry();
    },

    async hostedWeeklyDigest(tenantId, at) {
      const digest = d.digest;
      const ctx = await d.context(tenantId);
      if (!digest) return { teams: 0, sent: 0 };
      const period = digestPeriod(new Date(at));
      const tenant = await d.tenants.get(tenantId);
      const findings: Finding[] = [];
      let cursor: string | null = null;
      do {
        const page: { items: Finding[]; cursor: string | null } = await d.findings.listByState(ctx, ALL_STATES, { limit: 500, ...(cursor ? { cursor } : {}) });
        findings.push(...page.items.filter((f) => f.tenantId === tenantId));
        cursor = page.cursor;
      } while (cursor && findings.length < MAX_DIGEST_FINDINGS);
      const suppressions: Map<string, Suppression> = d.triage && findings.length
        ? await d.triage.suppressions(ctx, findings.map((f) => f.id), period.end)
        : new Map();
      // A workspace that never opened the Notifications page still has its default team (same rule as notifyOwner).
      await ensureDefaultTeam(ctx, d.teams);
      const teams = (await d.teams.list(ctx)).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
      const defaultTeamId = await d.teams.defaultTeamId(ctx);
      const known = new Set(teams.map((t) => t.id));
      // Coverage: the workspace's repositories now. Without it every digest said "Scanning 0 targets" (2026-12-07). No
      // snapshot of last week is kept, so there are no added/removed lines (before = after).
      const now = { targets: (await d.targets.list(ctx)).filter((t) => t.tenantId === tenantId).map((t) => t.id) };
      const coverage = { before: now, after: now };
      let sent = 0;
      let sentTeams = 0;
      for (const team of teams) {
        // Findings of an unknown team are the default team's (same fallback as notifyOwner).
        const mine = findings.filter((f) => f.owner.teamId === team.id || (team.id === defaultTeamId && !known.has(f.owner.teamId)));
        const fixes: ReleasedFix[] = mine
          .filter((f) => f.fix && f.state === 'FIX_AVAILABLE')
          .map((f) => ({
            advisoryId: f.advisoryId, packageName: f.asset.name, fixedVersion: f.fix!.targetVersion, releasedAt: f.fix!.foundAt, findingIds: [f.id],
            ...(f.asset.ecosystem ? { ecosystem: f.asset.ecosystem } : {}),
          }));
        const model = buildDigest({ period, findings: mine, suppressions, fixes, coverage });
        const c = model.counts;
        if (c.open === 0 && c.newThisWeek === 0 && c.fixedThisWeek === 0 && model.fixesReleased.length === 0) continue; // nothing to say
        sent += await sendWeeklyDigest(ctx, digest, { team, workspaceName: tenant?.name ?? tenantId, digest: model });
        sentTeams++;
      }
      ctx.logger.info('weekly digest', { teams: sentTeams, sent, period_start: period.start });
      return { teams: sentTeams, sent };
    },
  };
}
