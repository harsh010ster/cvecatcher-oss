/**
 * Typed data, validation, subjects and views for every EmailTemplateKey. The markup itself lives in
 * packages/notify/templates/<key>.html|.txt inside layout.html|.txt. `renderEmail` is pure and deterministic.
 */
import type { EmailTemplateKey, Finding, PriorityTier, Team } from '@cvecatcher/contracts';
import { buildActionCards, cardFindingOf, cardTextLines, type ActionCard, type DigestAction, type DigestModel } from './digest.js';
import { EmailTemplateDataError } from './errors.js';
import { loadTemplate, renderTemplate } from './template-engine.js';
import { unsubscribeCategoryOf } from './unsubscribe.js';

export const EMAIL_TEMPLATES: readonly EmailTemplateKey[] = [
  'magic-link', 'invite', 'finding-alert', 'weekly-digest', 'fix-released', 'scan-done', 'fix-available',
  'deletion-scheduled', 'deletion-completed', 'source-data-expiring',
];

export interface EmailTemplateData {
  'magic-link': { url: string; expiresInMinutes: number };
  invite: { workspaceName: string; inviterName: string; role: string; url: string; expiresAt: string };
  'finding-alert': {
    teamName: string; findingId: string; advisoryId: string; packageName: string; packageVersion: string; ecosystem?: string;
    targetRef: string; tier: PriorityTier; score: number; exploited: boolean; fixVersion?: string; url: string;
    /** The top action card for this finding (what to do, where, the command). Absent in older callers. */
    card?: ActionCard;
  };
  'weekly-digest': { teamName: string; workspaceName: string; digest: DigestModel; url: string };
  'fix-released': { teamName: string; findingId: string; advisoryId: string; packageName: string; currentVersion: string; fixVersion: string; targetRef: string; url: string };
  /**
   * The scan the person asked for (added the repository, pressed "Try again") finished. `problems` are
   * the open findings, `withFix` those with a fix, `packages` the packages checked; `url` opens the repository's report.
   */
  'scan-done': { repo: string; problems: number; withFix: number; packages: number; url: string };
  /**
   * After a daily re-match or scheduled rescan, the findings of one repository that had no fixed
   * version at the previous check and have one now. `url` opens the repository's findings. Ids, package names and
   * versions only.
   */
  'fix-available': { repo: string; findings: FixAvailableItem[]; url: string };
  /** A deletion request was accepted; it runs after `executeAfter` unless undone at `undoUrl`. */
  'deletion-scheduled': { scope: string; executeAfter: string; undoUrl: string };
  /** The deletion ran; `receiptUrl` downloads the signed receipt. */
  'deletion-completed': { scope: string; receiptId: string; receiptUrl: string };
  /** Source data kept for a disconnected host is deleted on `deleteAfter` unless reconnected. */
  'source-data-expiring': { tenantId: string; provider: string; deleteAfter: string; repos: number; reconnectUrl: string };
}

/** One row of the fix-available mail. */
export interface FixAvailableItem {
  advisoryId: string;
  packageName: string;
  currentVersion: string;
  fixVersion: string;
}

/** Most rows a fix-available mail accepts; the mail lists FIX_AVAILABLE_SHOWN of them and counts the rest. */
export const FIX_AVAILABLE_MAX = 500;
export const FIX_AVAILABLE_SHOWN = 25;

/** Everything the layout needs besides the template data. */
export interface RenderContext {
  productName: string;
  sender: { companyName: string; postalAddress?: string };
  /** Set for notification templates (never for account email). */
  unsubscribeUrl?: string;
  /**
   * Footer link "Suggest a feature or report a problem" (VC_EMAIL_CONTACT_URL). Absent: no such line.
   */
  contactUrl?: string;
}

export interface RenderedEmail {
  subject: string;
  html: string;
  text: string;
  /** True for account (transactional) email: no unsubscribe link. */
  account: boolean;
}

// ---------------------------------------------------------------- validation

type Kind = 'string' | 'number' | 'boolean' | 'url' | 'date' | 'tier';

function check(template: EmailTemplateKey, data: Record<string, unknown>, name: string, kind: Kind, optional = false): void {
  const v = data[name];
  if (v === undefined && optional) return;
  const fail = (d: string) => { throw new EmailTemplateDataError(template, name, d); };
  switch (kind) {
    case 'string':
      if (typeof v !== 'string' || v.trim() === '') fail('must be a non-empty string');
      if ((v as string).length > 500) fail('is too long');
      break;
    case 'number':
      if (typeof v !== 'number' || !Number.isFinite(v)) fail('must be a finite number');
      break;
    case 'boolean':
      if (typeof v !== 'boolean') fail('must be a boolean');
      break;
    case 'url': {
      if (typeof v !== 'string') fail('must be a URL');
      let u: URL | undefined;
      try { u = new URL(v as string); } catch { fail('must be a URL'); }
      if (u!.protocol !== 'https:' && !(u!.protocol === 'http:' && u!.hostname === 'localhost')) fail('must be an https URL');
      break;
    }
    case 'date':
      if (typeof v !== 'string' || Number.isNaN(Date.parse(v))) fail('must be an ISO date');
      break;
    case 'tier':
      if (v !== 'critical' && v !== 'high' && v !== 'medium' && v !== 'low') fail('must be a priority tier');
      break;
  }
}

const SPECS: { [K in EmailTemplateKey]: [string, Kind, boolean?][] } = {
  'magic-link': [['url', 'url'], ['expiresInMinutes', 'number']],
  invite: [['workspaceName', 'string'], ['inviterName', 'string'], ['role', 'string'], ['url', 'url'], ['expiresAt', 'date']],
  'finding-alert': [
    ['teamName', 'string'], ['findingId', 'string'], ['advisoryId', 'string'], ['packageName', 'string'], ['packageVersion', 'string'],
    ['ecosystem', 'string', true], ['targetRef', 'string'], ['tier', 'tier'], ['score', 'number'], ['exploited', 'boolean'],
    ['fixVersion', 'string', true], ['url', 'url'],
  ],
  'weekly-digest': [['teamName', 'string'], ['workspaceName', 'string'], ['url', 'url']],
  'fix-released': [
    ['teamName', 'string'], ['findingId', 'string'], ['advisoryId', 'string'], ['packageName', 'string'], ['currentVersion', 'string'],
    ['fixVersion', 'string'], ['targetRef', 'string'], ['url', 'url'],
  ],
  'scan-done': [['repo', 'string'], ['problems', 'number'], ['withFix', 'number'], ['packages', 'number'], ['url', 'url']],
  'fix-available': [['repo', 'string'], ['url', 'url']],
  'deletion-scheduled': [['scope', 'string'], ['executeAfter', 'date'], ['undoUrl', 'url']],
  'deletion-completed': [['scope', 'string'], ['receiptId', 'string'], ['receiptUrl', 'url']],
  'source-data-expiring': [['tenantId', 'string'], ['provider', 'string'], ['deleteAfter', 'date'], ['repos', 'number'], ['reconnectUrl', 'url']],
};

/** Checks `data` against the template's fields; throws EmailTemplateDataError naming the first bad field. */
export function validateTemplateData<K extends EmailTemplateKey>(template: K, data: Record<string, unknown>): EmailTemplateData[K] {
  if (!(EMAIL_TEMPLATES as readonly string[]).includes(template)) throw new EmailTemplateDataError(template, '(template)', 'is not a known template');
  for (const [name, kind, optional] of SPECS[template]) check(template, data, name, kind, optional);
  if (template === 'finding-alert' && data['card'] !== undefined && !isCard(data['card'])) throw new EmailTemplateDataError(template, 'card', 'must be an ActionCard');
  if (template === 'weekly-digest') {
    const d = data['digest'] as DigestModel | undefined;
    if (d && d.cards !== undefined && (!Array.isArray(d.cards) || !d.cards.every(isCard))) throw new EmailTemplateDataError(template, 'digest', 'cards must be ActionCards');
    if (!d || typeof d !== 'object' || !d.counts || !Array.isArray(d.topActions) || !Array.isArray(d.fixesReleased) || !d.coverage) {
      throw new EmailTemplateDataError(template, 'digest', 'must be a DigestModel (buildDigest output)');
    }
  }
  if (template === 'scan-done') {
    for (const n of ['problems', 'withFix', 'packages']) {
      const v = data[n] as number;
      if (!Number.isInteger(v) || v < 0) throw new EmailTemplateDataError(template, n, 'must be a whole number >= 0');
    }
  }
  if (template === 'fix-available') {
    const list = data['findings'];
    if (!Array.isArray(list) || list.length === 0) throw new EmailTemplateDataError(template, 'findings', 'must be a non-empty array');
    if (list.length > FIX_AVAILABLE_MAX) throw new EmailTemplateDataError(template, 'findings', `must have at most ${FIX_AVAILABLE_MAX} entries`);
    for (const [i, item] of list.entries()) {
      if (!item || typeof item !== 'object') throw new EmailTemplateDataError(template, `findings[${i}]`, 'must be an object');
      for (const k of ['advisoryId', 'packageName', 'currentVersion', 'fixVersion']) {
        const v = (item as Record<string, unknown>)[k];
        if (typeof v !== 'string' || v.trim() === '' || v.length > 200) throw new EmailTemplateDataError(template, `findings[${i}].${k}`, 'must be a non-empty string');
      }
    }
  }
  return data as EmailTemplateData[K];
}

function isCard(v: unknown): v is ActionCard {
  if (!v || typeof v !== 'object') return false;
  const c = v as Record<string, unknown>;
  return ['label', 'headline', 'title', 'detail', 'then', 'runIn'].every((k) => typeof c[k] === 'string') && Array.isArray(c['commands']) && Array.isArray(c['why']);
}

// ---------------------------------------------------------------- WP-123 action cards in e-mail

/**
 * Flat template fields of one card (design section 5): the same wording and order as the signed-in report, in plain
 * HTML (inline styles) and as text lines (cardTextLines). No links to the host here: the e-mail does not know the Git
 * host of the repository; the button opens the report, which links the file.
 */
export function cardView(c: ActionCard): object {
  return {
    label: c.label,
    headline: c.headline,
    title: c.title,
    detail: c.detail,
    exploitedCard: c.exploited > 0,
    whereText: c.where ? `${c.where.text}${c.where.declaration ? ` (${c.where.declaration})` : ''}` : '',
    via: c.via ?? '',
    commands: c.commands.map((cmd) => ({ cmd })),
    runIn: c.runIn,
    snippetFile: c.snippet?.file ?? '',
    snippetText: c.snippet?.text ?? '',
    workaround: c.workaround ?? '',
    then: c.then,
    why: c.why.map((w) => `${w.advisoryId}${w.exploited ? ' (exploited, KEV)' : ''}`).join(', '),
    repo: c.targetRef,
    noFix: c.kind === 'no-fix',
    lines: cardTextLines(c, true).map((text) => ({ text })),
  };
}

// ---------------------------------------------------------------- formatting helpers

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];

/** "3 December 2026" (UTC, locale-independent so snapshots are stable). */
export function formatDate(iso: string): string {
  const d = new Date(iso);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

/** Strips line breaks and control characters (header injection) and caps the length. */
export function cleanHeaderText(s: string, max = 200): string {
  const one = s.replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim();
  return one.length > max ? `${one.slice(0, max - 1)}…` : one;
}

const TIER_LABEL: Readonly<Record<PriorityTier, string>> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function describeAction(a: DigestAction): string {
  const pkg = `${a.packageName} ${a.version}`;
  const adv = a.advisoryIds.length === 1 ? a.advisoryIds[0]! : `${a.advisoryIds[0]} and ${plural(a.advisoryIds.length - 1, 'more advisory', 'more advisories')}`;
  switch (a.kind) {
    case 'upgrade':
      return `Upgrade ${pkg} to ${a.fixVersion ?? 'a fixed version'} in ${a.targetRef} (${adv})`;
    case 'review-pr':
      return `Review and merge the fix PR for ${pkg}${a.fixVersion ? ` → ${a.fixVersion}` : ''} in ${a.targetRef} (${adv})`;
    case 'triage':
      return `Decide whether ${a.targetRef} is affected by ${adv} in ${pkg}`;
    case 'mitigate':
      return `No fix released yet for ${adv} in ${pkg} (${a.targetRef}); consider a workaround`;
  }
}

// ---------------------------------------------------------------- subjects and views

/**
 * Subject and first line of the scan-done mail:
 *   "Scan of <repo> done: N problems, M with a fix"  (1 problem singular)
 *   "Scan of <repo> done: no known vulnerabilities in P packages"
 */
export function scanDoneHeadline(repo: string, problems: number, withFix: number, packages: number): string {
  if (problems > 0) return `Scan of ${repo} done: ${plural(problems, 'problem')}, ${withFix} with a fix`;
  return `Scan of ${repo} done: no known vulnerabilities in ${plural(packages, 'package')}`;
}

/** Subject and first line of the fix-available mail: "Fixes now available in <repo>: N vulnerabilities" (1 vulnerability singular). */
export function fixAvailableHeadline(repo: string, count: number): string {
  return `Fixes now available in ${repo}: ${plural(count, 'vulnerability', 'vulnerabilities')}`;
}

interface View {
  subject: string;
  /** Hidden preview line shown by mail clients after the subject. */
  preheader: string;
  /** Why the recipient gets this email (footer). */
  reason: string;
  body: object;
}

function viewFor<K extends EmailTemplateKey>(template: K, d: EmailTemplateData[K], product: string): View {
  switch (template) {
    case 'magic-link': {
      const x = d as EmailTemplateData['magic-link'];
      return {
        subject: `Your sign-in link for ${product}`,
        preheader: `This link works once and expires in ${plural(x.expiresInMinutes, 'minute')}.`,
        reason: `Someone asked to sign in to ${product} with this address. If it was not you, ignore this email.`,
        body: { ...x, product, expires: plural(x.expiresInMinutes, 'minute') },
      };
    }
    case 'invite': {
      const x = d as EmailTemplateData['invite'];
      return {
        subject: `${x.inviterName} invited you to ${x.workspaceName} on ${product}`,
        preheader: `Join as ${x.role}. The invitation expires on ${formatDate(x.expiresAt)}.`,
        reason: `${x.inviterName} invited this address to a ${product} workspace.`,
        body: { ...x, product, expires: formatDate(x.expiresAt) },
      };
    }
    case 'finding-alert': {
      const x = d as EmailTemplateData['finding-alert'];
      const label = x.exploited ? 'Exploited' : TIER_LABEL[x.tier];
      return {
        subject: `[${label}] ${x.advisoryId} in ${x.packageName} ${x.packageVersion} (${x.targetRef})`,
        preheader: x.fixVersion ? `Fix: upgrade to ${x.fixVersion}.` : 'No fixed version is known yet.',
        reason: `You are a member of the ${x.teamName} team, which owns ${x.targetRef}.`,
        body: { ...x, tierLabel: TIER_LABEL[x.tier], ecosystemSuffix: x.ecosystem ? ` (${x.ecosystem})` : '', cards: x.card ? [cardView(x.card)] : [], hasCard: !!x.card },
      };
    }
    case 'weekly-digest': {
      const x = d as EmailTemplateData['weekly-digest'];
      const g = x.digest;
      const actions = g.topActions.map((a) => ({ text: describeAction(a), exploited: a.exploited, tierLabel: TIER_LABEL[a.tier] }));
      const cov = g.coverage;
      const coverageLines = [
        ...(cov.targetsAdded.length ? [`Now scanning: ${cov.targetsAdded.join(', ')}`] : []),
        ...(cov.targetsRemoved.length ? [`No longer scanned: ${cov.targetsRemoved.join(', ')}`] : []),
        ...(cov.ecosystemsAdded.length ? [`New ecosystems: ${cov.ecosystemsAdded.join(', ')}`] : []),
        ...(cov.ecosystemsRemoved.length ? [`Ecosystems gone: ${cov.ecosystemsRemoved.join(', ')}`] : []),
      ];
      return {
        subject: `${x.teamName} weekly digest: ${plural(g.counts.open, 'open finding')}, ${plural(g.topActions.length + g.moreActions, 'thing', 'things')} to do`,
        preheader: g.counts.newThisWeek === 0
          ? `Quiet week: 0 new, ${g.counts.fixedThisWeek} fixed${g.counts.exploited ? `, ${g.counts.exploited} known exploited still open` : ''}.`
          : `${g.counts.newThisWeek} new, ${g.counts.fixedThisWeek} fixed this week${g.counts.exploited ? `, ${g.counts.exploited} known exploited` : ''}.`,
        reason: `You are a member of the ${x.teamName} team in ${x.workspaceName}.`,
        body: {
          ...x,
          week: `${formatDate(g.period.start)} to ${formatDate(new Date(Date.parse(g.period.end) - 1).toISOString())}`,
          counts: g.counts,
          byTier: `${g.counts.byTier.critical} critical, ${g.counts.byTier.high} high, ${g.counts.byTier.medium} medium, ${g.counts.byTier.low} low`,
          actions,
          hasActions: actions.length > 0,
          hasFixes: g.fixesReleased.length > 0,
          more: g.moreActions > 0 ? plural(g.moreActions, 'more action') : '',
          fixes: g.fixesReleased.map((f) => ({ text: `${f.packageName} ${f.fixedVersion} fixes ${f.advisoryId}${f.findings ? ` (${plural(f.findings, 'finding')})` : ''}` })),
          coverageLines: coverageLines.map((text) => ({ text })),
          targetsNow: plural(cov.targetsNow, 'target'),
          quiet: g.counts.open === 0 && g.fixesReleased.length === 0,
          // "quiet week, 0 new" whenever nothing new came in, and the top 3 action cards when there are.
          quietWeek: g.quietWeek ?? g.counts.newThisWeek === 0,
          cards: (g.cards ?? []).map(cardView),
          hasCards: (g.cards ?? []).length > 0,
          moreCards: (g.moreCards ?? 0) > 0 ? plural(g.moreCards, 'more action') : '',
          hasListOnly: actions.length > 0 && (g.cards ?? []).length === 0,
        },
      };
    }
    case 'fix-released': {
      const x = d as EmailTemplateData['fix-released'];
      return {
        subject: `Fix released: ${x.packageName} ${x.fixVersion} fixes ${x.advisoryId}`,
        preheader: `Upgrade ${x.packageName} from ${x.currentVersion} to ${x.fixVersion} in ${x.targetRef}.`,
        reason: `You are a member of the ${x.teamName} team, which owns ${x.targetRef}.`,
        body: x,
      };
    }
    case 'deletion-scheduled': {
      const x = d as EmailTemplateData['deletion-scheduled'];
      const what = x.scope === 'account' ? 'your account' : 'your workspace';
      return {
        subject: `Deletion of ${what} is scheduled for ${formatDate(x.executeAfter)}`,
        preheader: `You can undo it until ${formatDate(x.executeAfter)}.`,
        reason: `You asked ${product} to delete ${what}. We send this notice to every account that does, whatever its e-mail settings.`,
        body: { ...x, what, when: formatDate(x.executeAfter) },
      };
    }
    case 'deletion-completed': {
      const x = d as EmailTemplateData['deletion-completed'];
      const what = x.scope === 'account' ? 'your account' : 'your workspace';
      return {
        subject: `${what === 'your account' ? 'Your account' : 'Your workspace'} was deleted`,
        preheader: `Receipt ${x.receiptId}: what was deleted and when.`,
        reason: `You asked ${product} to delete ${what}. This is the receipt for that request; we send it whatever the e-mail settings were.`,
        body: { ...x, what },
      };
    }
    case 'source-data-expiring': {
      const x = d as EmailTemplateData['source-data-expiring'];
      const provider = cleanHeaderText(x.provider, 40);
      return {
        subject: `Data from ${provider} will be deleted on ${formatDate(x.deleteAfter)}`,
        preheader: `Reconnect ${provider} before then to keep it.`,
        reason: `You own a ${product} workspace whose ${provider} connection was removed. We send this notice about your data whatever the e-mail settings are.`,
        body: { ...x, provider, when: formatDate(x.deleteAfter), reposText: plural(x.repos, 'repository', 'repositories') },
      };
    }
    case 'scan-done': {
      const x = d as EmailTemplateData['scan-done'];
      const repo = cleanHeaderText(x.repo, 120);
      const headline = scanDoneHeadline(repo, x.problems, x.withFix, x.packages);
      return {
        subject: headline,
        preheader: x.problems > 0 ? 'Each problem with the smallest upgrade that fixes it.' : `We keep checking ${repo} every day.`,
        reason: `You get this because you asked ${product} to scan this repository and asked for e-mail reminders. One click below turns off all reminders, alerts and summaries.`,
        body: {
          headline,
          more: x.problems > 0
            ? 'The report lists each one and, where there is a fix, the smallest upgrade that fixes it.'
            : 'We keep checking it every day and tell you when a new vulnerability affects it.',
          url: x.url,
        },
      };
    }
    case 'fix-available': {
      const x = d as EmailTemplateData['fix-available'];
      const repo = cleanHeaderText(x.repo, 120);
      const headline = fixAvailableHeadline(repo, x.findings.length);
      const row = (f: FixAvailableItem) => ({
        advisoryId: cleanHeaderText(f.advisoryId, 80), packageName: cleanHeaderText(f.packageName, 120),
        currentVersion: cleanHeaderText(f.currentVersion, 60), fixVersion: cleanHeaderText(f.fixVersion, 60),
      });
      const rest = x.findings.length - FIX_AVAILABLE_SHOWN;
      return {
        subject: headline,
        preheader: x.findings.length === 1 ? 'It had no fixed version before. Upgrading to the fixed version removes it.' : 'They had no fixed version before. Upgrading to the fixed versions removes them.',
        reason: `You get this because you are a member of the team that owns ${repo} and asked for e-mail alerts. One click below turns off e-mails about new fixes.`,
        body: {
          headline,
          intro: x.findings.length === 1
            ? `Our latest check of ${repo} found a fixed version for a vulnerability that had none before.`
            : `Our latest check of ${repo} found fixed versions for vulnerabilities that had none before.`,
          rows: x.findings.slice(0, FIX_AVAILABLE_SHOWN).map(row),
          more: rest > 0 ? `And ${rest} more on the findings page.` : '',
          url: x.url,
        },
      };
    }
  }
  throw new EmailTemplateDataError(template, '(template)', 'is not a known template');
}

/** Renders subject, HTML and text for a template. Pure; throws EmailTemplateDataError on bad data. */
export function renderEmail<K extends EmailTemplateKey>(template: K, data: Record<string, unknown>, ctx: RenderContext): RenderedEmail {
  const d = validateTemplateData(template, data);
  const account = unsubscribeCategoryOf(template) === null;
  if (!account && !ctx.unsubscribeUrl) throw new EmailTemplateDataError(template, 'unsubscribeUrl', 'is required for notification email');
  const v = viewFor(template, d, ctx.productName);
  const subject = cleanHeaderText(v.subject);
  const layoutView = {
    subject, preheader: v.preheader, reason: v.reason, productName: ctx.productName,
    companyName: ctx.sender.companyName,
    // No postal address configured: the footer has no address line at all (no placeholder).
    hasPostalAddress: !!ctx.sender.postalAddress?.trim(), postalAddress: ctx.sender.postalAddress?.trim() ?? '',
    unsubscribeUrl: account ? '' : ctx.unsubscribeUrl!, account,
    hasContactUrl: !!ctx.contactUrl, contactUrl: ctx.contactUrl ?? '',
  };
  if (ctx.contactUrl !== undefined) check(template, { contactUrl: ctx.contactUrl }, 'contactUrl', 'url');
  const bodyHtml = renderTemplate(loadTemplate(`${template}.html`), v.body, 'html', `${template}.html`);
  const bodyText = renderTemplate(loadTemplate(`${template}.txt`), v.body, 'text', `${template}.txt`);
  const html = renderTemplate(loadTemplate('layout.html'), { ...layoutView, body: bodyHtml }, 'html', 'layout.html');
  const text = renderTemplate(loadTemplate('layout.txt'), { ...layoutView, body: bodyText.trim() }, 'text', 'layout.txt');
  return { subject, html, text: `${text.trim()}\n`, account };
}

// ---------------------------------------------------------------- data builders for notifiers

/** Template data for a finding alert. Only ids, package names and versions (EmailMessage.data rule). */
export function findingAlertData(f: Finding, team: Pick<Team, 'name'>, url: string): EmailTemplateData['finding-alert'] {
  return {
    teamName: team.name, findingId: f.id, advisoryId: f.advisoryId, packageName: f.asset.name, packageVersion: f.asset.version,
    ...(f.asset.ecosystem ? { ecosystem: f.asset.ecosystem } : {}),
    targetRef: f.targetRef, tier: f.priority.tier, score: f.priority.score,
    exploited: f.priority.factors.kev || f.priority.factors.malicious,
    ...(f.fix ? { fixVersion: f.fix.targetVersion } : {}),
    url,
    card: buildActionCards([cardFindingOf(f)])[0]!,
  };
}
