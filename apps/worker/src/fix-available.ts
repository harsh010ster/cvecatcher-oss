/**
 * The "fixes now available" e-mail. detect's recordCheck hands over, after a daily re-match or a
 * scheduled rescan, the findings of one repository that had no fixed version at the previous check and have one now.
 * This sends one mail per recipient listing them (advisory, package, current and fixed version) with a link to the
 * repository's findings.
 *
 * Recipients: the members of each finding's owning team (the same directory the finding alerts use), deduplicated.
 * Optional e-mail: only people who opted in (checked here, and again by the Mailer's consent gate: the template's
 * unsubscribe category is `fix-released`, so that opt-out stops it too). One mail per tenant, repository, check and
 * person (idempotency key), so a retried check never sends twice.
 */
import type { Finding, Mailer, TargetRepository, TenantContext } from '@cvecatcher/contracts';
import type { DailyCheckEmail } from '@cvecatcher/detect';
import {
  FIX_AVAILABLE_MAX, isPermanentEmailError, scanDoneReportUrl, type EmailConsent, type EmailTemplateData, type FixAvailableItem, type TeamMemberDirectory,
} from '@cvecatcher/notify';

export interface FixAvailableSenderDeps {
  mailer: Mailer;
  members: TeamMemberDirectory;
  targets: Pick<TargetRepository, 'get'>;
  /** The web app's base URL (VC_APP_BASE_URL); the link opens the repository's page with its findings. */
  appBaseUrl: string;
  consent?: EmailConsent;
}

export const fixAvailableIdempotencyKey = (tenantId: string, targetId: string, checkId: string, userId: string): string =>
  `fix-available:${tenantId}:${targetId}:${checkId}:${userId}`;

/** The mail's rows: one per advisory and package version (a finding per team would repeat it), sorted, capped. */
export function fixAvailableItems(findings: readonly Finding[]): FixAvailableItem[] {
  const rows = new Map<string, FixAvailableItem>();
  for (const f of findings) {
    if (!f.fix?.targetVersion) continue;
    const row = { advisoryId: f.advisoryId, packageName: f.asset.name, currentVersion: f.asset.version, fixVersion: f.fix.targetVersion };
    rows.set(JSON.stringify([row.packageName, row.currentVersion, row.advisoryId]), row);
  }
  return [...rows.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, r]) => r).slice(0, FIX_AVAILABLE_MAX);
}

export function fixAvailableSender(deps: FixAvailableSenderDeps): NonNullable<DailyCheckEmail['fixAvailable']> {
  return async (ctx: TenantContext, input) => {
    const items = fixAvailableItems(input.findings);
    if (items.length === 0) return;
    const target = await deps.targets.get(ctx, input.targetId);
    const data: EmailTemplateData['fix-available'] = {
      repo: target?.ref ?? input.findings[0]?.targetRef ?? input.targetId,
      findings: items,
      url: scanDoneReportUrl(deps.appBaseUrl, input.targetId),
    };
    const teamIds = [...new Set(input.findings.map((f) => f.owner.teamId))].sort();
    const userIds = new Set<string>();
    for (const teamId of teamIds) for (const id of await deps.members.memberUserIds(ctx, teamId)) userIds.add(id);
    let sent = 0;
    let retryable: unknown = null;
    for (const userId of [...userIds].sort()) {
      try {
        if (deps.consent && !(await deps.consent.hasOptedIn(userId))) continue;
        const r = await deps.mailer.send({
          to: { userId }, template: 'fix-available', data: { ...data, findings: items.map((i) => ({ ...i })) },
          idempotencyKey: fixAvailableIdempotencyKey(ctx.tenantId, input.targetId, input.checkId, userId),
        });
        if (!r.messageId.startsWith('suppressed:')) sent++;
      } catch (e) {
        if (isPermanentEmailError(e)) ctx.logger.warn('fix-available e-mail to a member failed permanently', { target_id: input.targetId, error: e instanceof Error ? e.name : 'unknown' });
        else retryable ??= e;
      }
    }
    ctx.logger.info('fix-available e-mail handled', { target_id: input.targetId, kind: input.kind, vulnerabilities: items.length, recipients: sent });
    if (retryable) throw retryable;
  };
}
