/**
 * Deciding on findings, one or many: not affected (with an OpenVEX justification), snooze until, accept the risk
 * until a review date, undo a snooze/acceptance. One dialog serves a single finding ("Manage") and a selection (the
 * bulk bar); bulk calls go to /v1/triage/* and partial failures are listed in plain words.
 * Assigning is a separate action ("Assign", components/assign.ts): infosec often hands a finding
 * to the team that knows whether it is affected, and that team decides here.
 */
import type { VexJustification } from '@cvecatcher/contracts';
import { ApiError, VEX_JUSTIFICATIONS, type BulkResult, type FindingItem, type SuppressionView, type TriageAction } from '../../api/types.js';
import { h, uid } from '../dom.js';
import { explainError, explainCode, renderExplained } from '../errors.js';
import { JUSTIFICATION_LABEL, countRows, formatDate, plural, safeHttpUrl, suppressionText } from '../model.js';
import { busy, field, modal, select, type AppContext } from '../ui.js';

export type TriageKind = 'not-affected' | 'snooze' | 'accepted-risk' | 'unsuppress';

export const TRIAGE_LABEL: Record<TriageKind, string> = {
  'not-affected': 'Not affected',
  snooze: 'Snooze',
  'accepted-risk': 'Accept risk',
  unsuppress: 'Undo snooze or acceptance',
};

const HELP: Record<TriageKind, string> = {
  'not-affected': 'Records a VEX statement: the vulnerable code cannot hurt you here. The finding leaves your report and exports as "not affected".',
  snooze: 'Hides the finding until the date you pick, then brings it back. Use it when a fix is planned.',
  'accepted-risk': 'You know about it and accept it until a review date. It comes back for review on that date.',
  unsuppress: 'Brings the finding back into your report now.',
};

const DAY = 86_400_000;
const isoDay = (ms: number) => new Date(ms).toISOString().slice(0, 10);
/** End of the picked day in UTC, so "until 3 Mar" includes 3 March everywhere. */
export const untilFromDate = (day: string): string => `${day}T23:59:59.000Z`;

export interface TriageDialogOptions {
  ctx: AppContext;
  findings: readonly FindingItem[];
  /**
   * The other findings of the same Findings row (one advisory + package version + repo in other files), by id: acted
   * on too (the finding page passes its row's files).
   */
  alsoIds?: readonly string[];
  /** Fixed action (bulk bar). Absent: the dialog lets the person pick. */
  kind?: TriageKind;
  trigger?: HTMLElement | null;
  /** After a call that changed at least one finding. */
  onDone: (result: BulkResult, kind: TriageKind) => void;
}

/** Runs one action against the api and returns the per-finding result. */
export async function runTriage(ctx: AppContext, ids: readonly string[], kind: TriageKind, form: { justification?: VexJustification; until?: string; reason?: string }): Promise<BulkResult> {
  const reason = (form.reason ?? '').trim();
  switch (kind) {
    case 'not-affected':
      return ctx.api.suppress(ids, { kind, justification: form.justification!, reason });
    case 'snooze':
    case 'accepted-risk':
      return ctx.api.suppress(ids, { kind, until: form.until!, reason } as TriageAction);
    case 'unsuppress':
      return ctx.api.unsuppress(ids);
  }
}

/** "Snoozed 3 findings until 3 Mar 2027." */
export function doneSentence(kind: TriageKind, n: number, extra: { until?: string } = {}): string {
  const what = plural(n, 'finding', 'findings');
  switch (kind) {
    case 'not-affected':
      return `Marked ${what} not affected.`;
    case 'snooze':
      return `Snoozed ${what} until ${formatDate(extra.until)}.`;
    case 'accepted-risk':
      return `Accepted the risk of ${what} until ${formatDate(extra.until)}.`;
    case 'unsuppress':
      return `Brought ${what} back into the report.`;
  }
}

/** Failures of a bulk call, grouped by reason. */
export function renderFailures(r: BulkResult): HTMLElement | null {
  const failed = r.results.filter((x): x is Extract<BulkResult['results'][number], { ok: false }> => !x.ok);
  if (!failed.length) return null;
  const byCode = new Map<string, { n: number; status: number }>();
  for (const f of failed) byCode.set(f.code, { n: (byCode.get(f.code)?.n ?? 0) + 1, status: f.status });
  return h(
    'div',
    { class: 'alert error', role: 'alert' },
    h('p', { class: 'alert-title' }, `${plural(failed.length, 'finding was', 'findings were')} not changed:`),
    h(
      'ul',
      null,
      [...byCode].map(([code, { n, status }]) => {
        const x = explainError(new ApiError(status, '', code));
        return h('li', null, `${n}: ${x.message} ${x.next}`);
      }),
    ),
  );
}

/** The decision every given finding carries (same kind, reason, date and justification), if any. */
export function earlierDecision(findings: readonly FindingItem[]): SuppressionView | undefined {
  const first = findings[0]?.suppression;
  if (!first) return undefined;
  const same = (s: SuppressionView | null | undefined) => !!s && s.kind === first.kind && s.reason === first.reason && s.until === first.until && s.justification === first.justification;
  return findings.every((f) => same(f.suppression)) ? first : undefined;
}

export function openTriageDialog(opts: TriageDialogOptions): void {
  const { ctx, findings } = opts;
  const ids = [...new Set([...findings.map((f) => f.id), ...(opts.alsoIds ?? [])])];
  const anySuppressed = findings.some((f) => f.suppression);
  const kinds: TriageKind[] = ['not-affected', 'snooze', 'accepted-risk', ...(anySuppressed ? (['unsuppress'] as const) : [])];
  // A Findings row is one advisory + package version + repo; its files count once.
  const rows = countRows(findings);
  const single = rows === 1 ? findings[0]! : undefined;
  // Changing a decision keeps the earlier one in view: the dialog starts from it (kind, reason,
  // justification, date) instead of an empty form. Bulk: only when every selected finding carries the same decision.
  const prior = earlierDecision(findings);
  let kind: TriageKind = opts.kind ?? prior?.kind ?? 'not-affected';
  // Each finding of a row is one file.
  const files = single ? ids.length : 0;
  const subject = single
    ? `${single.advisoryId} in ${single.asset.name}@${single.asset.version}${files > 1 ? ` (in ${files} files)` : ''}`
    : plural(rows, 'selected finding', 'selected findings');

  const errorBox = h('div', { class: 'error-slot' });
  const formBody = h('div', { class: 'triage-fields' });
  const help = h('p', { class: 'hint', id: uid('triage-help') });

  // Controls (kept across kind changes so typed text survives switching).
  const justification = select('justification', [['', 'Choose a reason…'], ...VEX_JUSTIFICATIONS.map((j) => [j, JUSTIFICATION_LABEL[j]] as const)]);
  justification.required = true;
  const until = h('input', { type: 'date', name: 'until', required: true, min: isoDay(ctx.now() + DAY) }) as HTMLInputElement;
  const reason = h('textarea', { name: 'reason', rows: 3, maxlength: 2000, required: true }) as HTMLTextAreaElement;
  if (prior?.reason) reason.value = prior.reason;
  if (prior?.justification) justification.value = prior.justification;
  const priorDay = prior?.until && Date.parse(prior.until) > ctx.now() + DAY ? prior.until.slice(0, 10) : undefined;

  const drawFields = () => {
    help.textContent = HELP[kind];
    const parts: HTMLElement[] = [];
    if (kind === 'not-affected') parts.push(field('Why is it not affected?', justification, 'These are the standard VEX justifications auditors expect.'));
    if (kind === 'snooze' || kind === 'accepted-risk') {
      until.value = priorDay && prior?.kind === kind ? priorDay : isoDay(ctx.now() + (kind === 'snooze' ? 14 : 90) * DAY);
      parts.push(field(kind === 'snooze' ? 'Snooze until' : 'Review the risk on', until));
    }
    if (prior && kind !== 'unsuppress') parts.unshift(h('p', { class: 'note earlier-decision' }, `Current decision: ${suppressionText(prior)}${prior.reason ? ` · “${prior.reason}”` : ''}. Its reason is filled in below; edit it to explain the change.`));
    if (kind !== 'unsuppress') parts.push(field('Reason', reason, 'A sentence for your team and auditors. Visible to members of this workspace.'));
    formBody.replaceChildren(...parts);
  };

  const chooser = opts.kind
    ? null
    : h(
        'fieldset',
        { class: 'choices' },
        h('legend', null, 'What do you want to do?'),
        kinds.map((k) => {
          const id = uid('kind');
          const input = h('input', { type: 'radio', name: 'kind', id, value: k, checked: k === kind, onchange: () => ((kind = k), errorBox.replaceChildren(), drawFields()) });
          return h('div', { class: 'choice' }, input, h('label', { for: id }, TRIAGE_LABEL[k]));
        }),
      );

  const pr = single ? safeHttpUrl(single.remediation?.url) : undefined;
  const submit = h('button', { type: 'submit', class: 'button primary' }, 'Apply');
  const form = h(
    'form',
    { class: 'triage-form', novalidate: true, 'aria-describedby': help.id },
    h('p', { class: 'triage-subject' }, subject),
    chooser,
    help,
    formBody,
    errorBox,
    h(
      'div',
      { class: 'form-actions' },
      pr ? h('a', { class: 'button subtle', href: pr, target: '_blank', rel: 'noopener noreferrer' }, 'Open the fix PR', h('span', { class: 'visually-hidden' }, ' (opens in a new tab)')) : null,
      h('button', { type: 'button', class: 'button subtle', onclick: () => m.close() }, 'Cancel'),
      submit,
    ),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    errorBox.replaceChildren();
    const k = kind;
    if (k === 'not-affected' && !justification.value) return void errorBox.replaceChildren(renderExplained(explainCode('invalid_justification')));
    if ((k === 'snooze' || k === 'accepted-risk') && (!until.value || Date.parse(untilFromDate(until.value)) <= ctx.now())) return void errorBox.replaceChildren(renderExplained(explainCode('invalid_until')));
    if (k !== 'unsuppress' && !reason.value.trim()) {
      errorBox.replaceChildren(renderExplained(explainCode('invalid_reason')));
      reason.focus();
      return;
    }
    const input = {
      ...(k === 'not-affected' ? { justification: justification.value as VexJustification } : {}),
      ...(k === 'snooze' || k === 'accepted-risk' ? { until: untilFromDate(until.value) } : {}),
      reason: reason.value,
    };
    void busy(submit, 'Applying…', () => runTriage(ctx, ids, k, input)).then(
      (r) => {
        if (r.succeeded) {
          const ok = new Set(r.results.filter((x) => x.ok).map((x) => x.id));
          const changedRows = countRows(findings.filter((f) => ok.has(f.id))) || 1;
          ctx.announce(doneSentence(k, changedRows, input.until ? { until: input.until } : {}));
          opts.onDone(r, k);
        }
        const failures = renderFailures(r);
        if (failures) errorBox.replaceChildren(failures);
        else m.close();
      },
      (err: unknown) => errorBox.replaceChildren(renderExplained(explainError(err))),
    );
  });
  drawFields();
  const m = modal(opts.kind ? TRIAGE_LABEL[opts.kind] : 'Manage this finding', form, { returnFocus: opts.trigger ?? null });
}

/** The bar above the table when findings are selected. */
export function renderBulkBar(opts: { ctx: AppContext; selected: readonly FindingItem[]; onClear: () => void; onDone: TriageDialogOptions['onDone']; onAssign?: (trigger: HTMLElement) => void }): HTMLElement | null {
  if (!opts.selected.length) return null;
  const n = countRows(opts.selected);
  const btn = (k: TriageKind) =>
    h('button', { type: 'button', class: 'button small', 'aria-haspopup': 'dialog', onclick: (e: Event) => openTriageDialog({ ctx: opts.ctx, findings: opts.selected, kind: k, trigger: e.currentTarget as HTMLElement, onDone: opts.onDone }) }, `${TRIAGE_LABEL[k]}…`);
  return h(
    'div',
    { class: 'bulk-bar', role: 'region', 'aria-label': 'Bulk actions' },
    h('p', { class: 'bulk-count' }, `${plural(n, 'finding', 'findings')} selected`),
    h('div', { class: 'bulk-actions' }, btn('not-affected'), btn('snooze'), btn('accepted-risk'), opts.selected.some((f) => f.suppression) ? btn('unsuppress') : null,
      opts.onAssign ? h('button', { type: 'button', class: 'button small', 'aria-haspopup': 'dialog', onclick: (e: Event) => opts.onAssign!(e.currentTarget as HTMLElement) }, 'Assign…') : null,
    ),
    h('button', { type: 'button', class: 'button subtle small', onclick: opts.onClear }, 'Clear selection'),
  );
}
