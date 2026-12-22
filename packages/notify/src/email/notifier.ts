/**
 * Email implementation of the `Notifier` contract, plus the weekly digest sender.
 *
 * notify(): exploited (KEV / malicious) or high-priority (critical, high) findings -> a finding-alert right away to
 *   every member of the owning team; everything else -> the weekly digest (recorded in the optional DigestInbox).
 * update(): email cannot be edited. A digest-only finding that became urgent gets its alert now; an alerted finding
 *   that reached FIX_AVAILABLE gets a fix-released email. Everything else is left to the digest.
 *
 * TODO(contracts): NotifierKey has no 'email' and TeamChannels no `email`; see the PR's contract-change requests.
 * Until then the key is cast, and `createNotifyActivities` (which maps keys to channels) will not call this notifier.
 */
import type {
  EmailMessage, Finding, Mailer, MessageRef, NotificationEvent, Notifier, NotifierKey, Team, TeamRepository, TenantContext,
} from '@cvecatcher/contracts';
import { isExploited } from './digest.js';
import type { DigestModel } from './digest.js';
import { isPermanentEmailError } from './errors.js';
import type { EmailConsent } from './stores.js';
import { findingAlertData, type EmailTemplateData } from './templates.js';

/** Who is on a team (user ids). Wired by the integrator over accounts memberships + team assignment. */
export interface TeamMemberDirectory {
  memberUserIds(ctx: TenantContext, teamId: string): Promise<string[]>;
}

/** Records findings deferred to the weekly digest (optional; the digest job can also query findings directly). */
export interface DigestInbox {
  add(ctx: TenantContext, teamId: string, findingId: string): Promise<void>;
}

/** Deep links into the web app (Wave 14 owns the URLs). */
export interface EmailLinks {
  finding(ctx: TenantContext, findingId: string): string;
  findings(ctx: TenantContext, teamId: string): string;
}

export const EMAIL_NOTIFIER_KEY: NotifierKey = 'email';

export interface EmailNotifierOptions {
  mailer: Mailer;
  members: TeamMemberDirectory;
  /** Alerts and fix-released mails go only to members who opted in to optional e-mail. */
  consent: EmailConsent;
  links: EmailLinks;
  digestInbox?: DigestInbox;
  /** Used by update() to show the team's name (the MessageRef only carries its id). */
  teams?: Pick<TeamRepository, 'get'>;
}

/**
 * Urgent = send now instead of waiting for the digest. Same rule as the daily check (`checkEmail`, detect's
 * activities/checks.ts): exploited, or critical with a fix. Everything else waits for the weekly
 * summary; a deferred finding is alerted later when it becomes urgent (exploited, or its fix ships).
 */
export function isUrgent(event: NotificationEvent): boolean {
  if (event.kind === 'digest' || event.kind === 'state_changed' || event.kind === 'fixed') return false;
  const f = event.finding;
  // Pricing 2026-12-02: Free ('exploited-only') alerts right away only for exploited findings.
  if (event.alertCadence === 'exploited-only') return isExploited(f);
  return isExploited(f) || (f.priority.tier === 'critical' && f.fix !== undefined);
}

/**
 * Sends one email per user who opted in to optional e-mail (the others are skipped, not counted); retryable failures are
 * re-thrown after everyone else was tried (idempotency keys make the retry safe).
 */
async function sendToAll(ctx: TenantContext, mailer: Mailer, consent: EmailConsent, userIds: readonly string[], build: (userId: string) => EmailMessage): Promise<number> {
  let sent = 0;
  let retryable: unknown = null;
  for (const userId of [...new Set(userIds)].sort()) {
    try {
      if (!(await consent.hasOptedIn(userId))) continue;
      const r = await mailer.send(build(userId));
      if (!r.messageId.startsWith('suppressed:')) sent++;
    } catch (err) {
      if (isPermanentEmailError(err)) ctx.logger.warn('email to team member failed permanently', { user_id: userId, error: (err as Error).name });
      else retryable ??= err;
    }
  }
  if (retryable) throw retryable;
  return sent;
}

export class EmailNotifier implements Notifier {
  readonly key = EMAIL_NOTIFIER_KEY;
  constructor(private readonly opts: EmailNotifierOptions) {}

  async notify(ctx: TenantContext, team: Team, event: NotificationEvent): Promise<MessageRef> {
    const f = event.finding;
    if (isUrgent(event)) {
      const sent = await this.alert(ctx, team, f);
      ctx.logger.info('email finding alert sent', { team_id: team.id, finding_id: f.id, recipients: sent });
      return { provider: this.key, channel: `team:${team.id}`, id: `alert:${f.id}` };
    }
    await this.opts.digestInbox?.add(ctx, team.id, f.id);
    ctx.logger.debug('finding deferred to weekly digest', { team_id: team.id, finding_id: f.id });
    return { provider: this.key, channel: `team:${team.id}`, id: `digest:${f.id}` };
  }

  async update(ctx: TenantContext, ref: MessageRef, event: NotificationEvent): Promise<void> {
    const teamId = ref.channel.startsWith('team:') ? ref.channel.slice(5) : event.finding.owner.teamId;
    const team: Pick<Team, 'id' | 'name'> = (await this.opts.teams?.get(ctx, teamId)) ?? { id: teamId, name: teamId };
    const f = event.finding;
    if (ref.id.startsWith('digest:') && isUrgent(event)) {
      await this.alert(ctx, team, f);
      ctx.logger.info('email finding alert sent on escalation', { team_id: teamId, finding_id: f.id });
    } else if (ref.id.startsWith('alert:') && f.state === 'FIX_AVAILABLE' && f.fix && event.alertCadence !== 'exploited-only') {
      // Fix-released alerts are a Team feature (Watch); Free sees the fix in the weekly summary.
      const fix = f.fix;
      const data: EmailTemplateData['fix-released'] = {
        teamName: team.name, findingId: f.id, advisoryId: f.advisoryId, packageName: f.asset.name, currentVersion: f.asset.version,
        fixVersion: fix.targetVersion, targetRef: f.targetRef, url: this.opts.links.finding(ctx, f.id),
      };
      const members = await this.opts.members.memberUserIds(ctx, teamId);
      await sendToAll(ctx, this.opts.mailer, this.opts.consent, members, (userId) => ({
        to: { userId }, template: 'fix-released', data: { ...data },
        idempotencyKey: `fix-released:${ctx.tenantId}:${f.id}:${fix.targetVersion}:${userId}`,
      }));
      ctx.logger.info('email fix-released sent', { team_id: teamId, finding_id: f.id });
    }
  }

  private async alert(ctx: TenantContext, team: Pick<Team, 'id' | 'name'>, f: Finding): Promise<number> {
    const members = await this.opts.members.memberUserIds(ctx, team.id);
    if (members.length === 0) ctx.logger.warn('team has no members to email', { team_id: team.id });
    const data = findingAlertData(f, team, this.opts.links.finding(ctx, f.id));
    return sendToAll(ctx, this.opts.mailer, this.opts.consent, members, (userId) => ({
      to: { userId }, template: 'finding-alert', data: { ...data },
      idempotencyKey: `finding-alert:${ctx.tenantId}:${f.id}:${userId}`,
    }));
  }
}

/** Sends one team's digest to its members who opted in to optional e-mail. Idempotent per (tenant, team, week, user). Returns how many were sent. */
export async function sendWeeklyDigest(
  ctx: TenantContext,
  deps: { mailer: Mailer; members: TeamMemberDirectory; links: EmailLinks; consent: EmailConsent },
  input: { team: Pick<Team, 'id' | 'name'>; workspaceName: string; digest: DigestModel },
): Promise<number> {
  const members = await deps.members.memberUserIds(ctx, input.team.id);
  const data: EmailTemplateData['weekly-digest'] = {
    teamName: input.team.name, workspaceName: input.workspaceName, digest: input.digest, url: deps.links.findings(ctx, input.team.id),
  };
  const sent = await sendToAll(ctx, deps.mailer, deps.consent, members, (userId) => ({
    to: { userId }, template: 'weekly-digest', data: { ...data },
    idempotencyKey: `weekly-digest:${ctx.tenantId}:${input.team.id}:${input.digest.period.start}:${userId}`,
  }));
  ctx.logger.info('weekly digest sent', { team_id: input.team.id, recipients: sent, period_start: input.digest.period.start });
  return sent;
}
