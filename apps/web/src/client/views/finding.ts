/**
 * /findings/<id>: one finding, the actions on it and its history (GET /v1/findings/:id/history).
 * History names no people: the actor is "you" or "a workspace member" (governance: people are not shown).
 */
import type { DueDays, FindingItem, HistoryEvent, HistoryPage } from '../../api/types.js';
import { renderFacts, renderFix, renderVerdict, renderVex } from '../components/findingDetail.js';
import { renderFindingFeedback } from '../components/feedback.js';
import { renderTimeline } from '../components/timeline.js';
import { scanIndex, type ExploitationNow, type ScanIndex } from '../urgency.js';
import { teamName } from '../components/findingsTable.js';
import { TRIAGE_LABEL, openTriageDialog, type TriageKind } from '../components/triage.js';
import { assignablePeople, openAssignDialog } from '../components/assign.js';
import { fill, h } from '../dom.js';
import { renderError } from '../errors.js';
import { JUSTIFICATION_LABEL, STATE_LABEL, SUPPRESSION_KIND_LABEL, aiAssistedParts, formatDate, isKev, safeHttpUrl } from '../model.js';
import { errorPage, loading, type AppContext } from '../ui.js';
import type { VexJustification } from '@cvecatcher/contracts';

/** One history line in plain words. */

/**
 * "Back" returns to the page you came from (the Findings list, a saved report, the repository) with
 * its scroll and filters; opened directly or in a new tab, it goes to the Findings list.
 */
function backLink(): HTMLElement {
  const a = h('a', { href: '/findings' }, '← Back');
  a.addEventListener('click', (e) => {
    let sameSite = false;
    try {
      sameSite = !!document.referrer && new URL(document.referrer).origin === window.location.origin;
    } catch {
      sameSite = false;
    }
    if (sameSite && window.history.length > 1) {
      e.preventDefault();
      window.history.back();
    }
  });
  return a;
}

export function historyText(e: HistoryEvent, ctx: Pick<AppContext, 'teams' | 'session'>, people: ReadonlyMap<string, string> = new Map()): string {
  const mine = !!e.by && ((!!ctx.session.user && e.by === ctx.session.user.id) || e.by === ctx.session.personRef);
  // ("you make a decision"): the history names who decided, from the workspace's own member list
  // (members already see each other under People). Someone no longer in the workspace reads "A former member".
  const named = e.by ? people.get(e.by) : undefined;
  const who = mine ? 'You' : named ?? (e.by && people.size ? 'A former member' : 'A workspace member');
  const kind = e.kind === 'snooze' || e.kind === 'accepted-risk' || e.kind === 'not-affected' ? e.kind : undefined;
  switch (e.type) {
    case 'suppressed':
      if (kind === 'not-affected') return `${who} marked it not affected${e.justification ? `: ${JUSTIFICATION_LABEL[e.justification as VexJustification] ?? e.justification}` : ''}.`;
      if (kind === 'snooze') return `${who} snoozed it until ${formatDate(e.until)}.`;
      if (kind === 'accepted-risk') return `${who} accepted the risk until ${formatDate(e.until)}.`;
      return `${who} suppressed it.`;
    case 'unsuppressed':
      if (kind === 'snooze') return `${who} ended the snooze; it is back in the report.`;
      if (kind === 'accepted-risk') return `${who} withdrew the risk acceptance; it is back in the report.`;
      if (kind === 'not-affected') return `${who} withdrew "not affected"; it is back in the report.`;
      return `${who} brought it back into the report.`;
    case 'expired':
      return `${kind ? SUPPRESSION_KIND_LABEL[kind] : 'Suppression'} ended; it is back in the report.`;
    case 'assigned':
      if (e.teamId) return `${who} assigned it to ${teamName(ctx.teams, e.teamId)}.`;
      if (e.userId) return `${who} assigned it to ${e.userId === ctx.session.personRef ? 'you' : (people.get(e.userId) ?? 'a former member')}.`;
      return `${who} removed the assignment.`;
    default:
      return `${who}: ${e.type.replace(/_/g, ' ')}.`;
  }
}

/**
 * The Findings list shows one row per advisory + package version + repository; this lists the
 * row's files (each its own finding, linked). Nothing for a single file: the Details already name its manifest.
 */
export function renderFiles(f: FindingItem): HTMLElement | null {
  const files = f.files ?? [];
  if (files.length < 2) return null;
  return h(
    'section',
    { 'aria-labelledby': 'd-files' },
    h('h2', { id: 'd-files' }, `Found in ${files.length} files`),
    h('p', { class: 'muted' }, `The same ${f.asset.name}@${f.asset.version} in ${f.targetRef}. Actions on this page apply to all of them.`),
    h(
      'ul',
      { class: 'files' },
      files.map((x) =>
        h(
          'li',
          null,
          x.findingId === f.id ? h('span', { class: 'mono', 'aria-current': 'page' }, x.manifestPath ?? '(no manifest)') : h('a', { class: 'mono', href: `/findings/${encodeURIComponent(x.findingId)}` }, x.manifestPath ?? '(no manifest)'),
          ' ',
          h('span', { class: `state state-${x.state.toLowerCase()}` }, STATE_LABEL[x.state]),
        ),
      ),
    ),
  );
}

export async function showFinding(ctx: AppContext, el: HTMLElement, id: string): Promise<void> {
  fill(el, loading('Loading the finding…'));
  let finding: FindingItem;
  try {
    finding = await ctx.api.getFinding(id);
  } catch (e) {
    if (ctx.alive()) fill(el, h('p', null, backLink()), errorPage('Could not load this finding', e));
    return;
  }
  // Names of the people a finding can be assigned to (hosted workspaces).
  let people = new Map<string, string>();
  if (ctx.session.user) {
    await ctx.api.listMembers(ctx.session.tenantId).then(
      (m) => {
        people = new Map(assignablePeople(m).map((p) => [p.ref, p.name]));
        // The history names its actors by workspace user id; assignments use person refs. Both resolve to a name.
        for (const x of m) if (!people.has(x.userId)) people.set(x.userId, x.displayName || x.email || 'Member');
      },
      () => undefined,
    );
  }
  let history: HistoryPage | undefined;
  let historyError: unknown;
  let older: HistoryEvent[] = [];
  const loadHistory = async () => {
    try {
      history = await ctx.api.getHistory(id);
      older = [];
      historyError = undefined;
      // The history route also returns the current suppression: use it when the finding view lacks one.
      if (finding.suppression === undefined) finding = { ...finding, suppression: history.current.suppression };
    } catch (e) {
      historyError = e;
    }
  };
  // Today's exploitation data and the scan times for the timeline; the page works without them.
  let exploitation: ExploitationNow | undefined;
  let scans: ScanIndex | undefined;
  let policy: DueDays | undefined;
  await Promise.all([
    loadHistory(),
    ctx.api.getReportSummary().then(
      (s) => {
        exploitation = s.exploitation[finding.advisoryId];
        scans = scanIndex(s.repos);
        policy = s.duePolicy;
      },
      () => undefined,
    ),
  ]);
  if (!ctx.alive()) return;

  const refresh = async () => {
    try {
      finding = await ctx.api.getFinding(id);
    } catch {
      /* keep the old view; the history reload below shows any problem */
    }
    await loadHistory();
    draw();
  };

  const draw = () => {
    if (!ctx.alive()) return;
    const f = finding;
    const ai = aiAssistedParts(f);
    const act = (k: TriageKind) =>
      // The actions apply to every file of the finding's row (same advisory, package version and repo).
      h('button', { type: 'button', class: 'button', 'aria-haspopup': 'dialog', onclick: (e: Event) => openTriageDialog({ ctx, findings: [finding], alsoIds: (finding.files ?? []).map((x) => x.findingId), kind: k, trigger: e.currentTarget as HTMLElement, onDone: () => void refresh() }) }, `${TRIAGE_LABEL[k]}…`);
    const pr = safeHttpUrl(f.remediation?.url);
    const items = [...(history?.items ?? []), ...older].sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : 0));
    fill(
      el,
      h('p', null, backLink()),
      h('header', { class: 'page-head' }, h('div', null, h('h1', null, f.advisoryId, isKev(f) ? h('span', { class: 'badge kev' }, 'KEV') : null), h('p', { class: 'lede mono' }, `${f.asset.name}@${f.asset.version} in ${f.targetRef}`))),
      ai.length ? h('p', { class: 'ai-notice', role: 'note' }, h('strong', null, 'AI-assisted: '), `${ai.join(', ')}. Generated with AI; check the evidence before relying on it.`) : null,
      ctx.canAct
        ? h(
            'div',
            { class: 'action-bar', role: 'group', 'aria-label': 'Actions on this finding' },
            act('not-affected'),
            act('snooze'),
            act('accepted-risk'),
            h('button', { type: 'button', class: 'button', 'aria-haspopup': 'dialog', onclick: (e: Event) => openAssignDialog({ ctx, findings: [finding], alsoIds: (finding.files ?? []).map((x) => x.findingId), trigger: e.currentTarget as HTMLElement, onDone: () => void refresh() }) }, 'Assign…'),
            finding.suppression ? act('unsuppress') : null,
            pr ? h('a', { class: 'button primary', href: pr, target: '_blank', rel: 'noopener noreferrer' }, 'Open the fix PR', h('span', { class: 'visually-hidden' }, ' (opens in a new tab)')) : null,
          )
        : h('p', { class: 'muted' }, 'Your role can see findings but not act on them.'),
      h('section', { 'aria-labelledby': 'd-facts' }, h('h2', { id: 'd-facts' }, 'Details'), renderFacts(f, ctx.teams, { names: people, ...(ctx.session.personRef ? { me: ctx.session.personRef } : {}) })),
      renderFiles(f),
      renderTimeline({ finding: f, nowMs: ctx.now(), entitled: ctx.entitled, ...(exploitation ? { exploitation } : {}), ...(scans ? { scans } : {}), ...(policy ? { policy } : {}) }),
      renderVex(f),
      renderVerdict(f),
      renderFix(finding, ctx.entitled),
      // "Is this finding wrong?" (reason + optional one-line comment; feeds the weekly false-positive list).
      renderFindingFeedback({ advisoryId: f.advisoryId, ...(f.asset.ecosystem ? { ecosystem: f.asset.ecosystem } : {}), send: (b) => ctx.api.sendFeedback(b) }),
      h(
        'section',
        { 'aria-labelledby': 'd-history' },
        h('h2', { id: 'd-history' }, 'History'),
        historyError
          ? renderError(historyError, 'The history could not be loaded.')
          : items.length
            ? h(
                'ol',
                { class: 'history' },
                items.map((e) =>
                  h(
                    'li',
                    null,
                    h('time', { datetime: e.at }, formatDate(e.at)),
                    ' ',
                    historyText(e, ctx, people),
                    // Every decision keeps its reason in the history, earlier ones included.
                    typeof e.reason === 'string' && e.reason ? h('span', { class: 'history-reason' }, ' Reason: ', h('q', null, e.reason)) : null,
                  ),
                ),
              )
            : h('p', null, 'No triage actions yet.'),
        history?.nextCursor
          ? h(
              'button',
              {
                type: 'button',
                class: 'button subtle',
                onclick: () =>
                  void ctx.api.getHistory(id, history!.nextCursor!).then(
                    (p) => {
                      older = [...older, ...p.items];
                      history = { ...history!, nextCursor: p.nextCursor };
                      draw();
                    },
                    (e: unknown) => ((historyError = e), draw()),
                  ),
              },
              'Show older entries',
            )
          : null,
      ),
    );
  };
  draw();
}
