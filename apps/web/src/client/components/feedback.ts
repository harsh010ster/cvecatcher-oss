/**
 * WP-106 feedback in the product, for the integrator to mount:
 * - renderFindingFeedback: "Is this finding wrong?" on every finding (reasons: not used, wrong version, already fixed,
 *   not exploitable, other) with an optional one-line comment. Sends the advisory id and ecosystem only.
 * - renderReportFeedback: thumbs up/down on the report plus a one-line comment box.
 * Both post to POST /v1/feedback through a FeedbackSender (httpFeedbackSender for the real API).
 */
import { CSRF_HEADER, type FetchLike } from '../../api/client.js';
import { h, uid } from '../dom.js';

export type FeedbackReason = 'not-used' | 'wrong-version' | 'already-fixed' | 'not-exploitable' | 'other';
export const FEEDBACK_REASONS: readonly FeedbackReason[] = ['not-used', 'wrong-version', 'already-fixed', 'not-exploitable', 'other'];
export const FEEDBACK_REASON_LABEL: Record<FeedbackReason, string> = {
  'not-used': 'We do not use this package',
  'wrong-version': 'The version is wrong',
  'already-fixed': 'Already fixed',
  'not-exploitable': 'Not exploitable in our code',
  other: 'Something else',
};
export const FEEDBACK_TEXT_MAX = 280;

export type FeedbackBody =
  | { kind: 'finding-wrong'; advisoryId: string; ecosystem?: string; reason: FeedbackReason; text?: string; surface: 'finding' }
  | { kind: 'thumbs'; rating: 1 | -1; text?: string; surface: 'report' }
  | { kind: 'comment'; text: string; surface: 'report' | 'finding' };

export type FeedbackSender = (body: FeedbackBody) => Promise<void>;

export class FeedbackError extends Error {
  constructor(readonly status: number) {
    super(status === 429 ? 'You sent a lot of feedback just now. Please try again in a while.' : 'Your feedback could not be sent. Please try again.');
  }
}

/** POST /v1/feedback with the session cookie (and the CSRF token) or a bearer token. */
export function httpFeedbackSender(opts: { fetch: FetchLike; baseUrl?: string; csrf?: () => string | undefined; getAccessToken?: () => string | undefined }): FeedbackSender {
  return async (body) => {
    const headers: Record<string, string> = { 'content-type': 'application/json', accept: 'application/json' };
    const csrf = opts.csrf?.();
    if (csrf) headers[CSRF_HEADER] = csrf;
    const token = opts.getAccessToken?.();
    if (token) headers.authorization = `Bearer ${token}`;
    const res = await opts.fetch(`${opts.baseUrl ?? ''}/v1/feedback`, { method: 'POST', headers, credentials: 'same-origin', body: JSON.stringify(body) });
    if (!res.ok) throw new FeedbackError(res.status);
  };
}

/** One line, trimmed, capped (the API redacts emails, URLs and paths as well). */
export function cleanFeedbackText(text: string): string | undefined {
  const t = text.replace(/\s+/g, ' ').trim().slice(0, FEEDBACK_TEXT_MAX);
  return t || undefined;
}

function commentInput(label: string): { el: HTMLElement; input: HTMLInputElement } {
  const id = uid('feedback-text');
  const input = h('input', { id, type: 'text', name: 'text', maxlength: FEEDBACK_TEXT_MAX, autocomplete: 'off', class: 'feedback-text' }) as HTMLInputElement;
  return {
    input,
    el: h('div', { class: 'field' }, h('label', { for: id }, label), input, h('p', { class: 'hint' }, 'Please leave out names, emails and code.')),
  };
}

function statusBox(): { el: HTMLElement; error(msg: string): void; clear(): void } {
  const el = h('p', { class: 'feedback-status', role: 'status', 'aria-live': 'polite' });
  return {
    el,
    error: (msg) => { el.className = 'feedback-status alert error'; el.textContent = msg; },
    clear: () => { el.className = 'feedback-status'; el.textContent = ''; },
  };
}

function thanks(text: string): HTMLElement {
  return h('p', { class: 'feedback-thanks', role: 'status' }, text);
}

export interface FindingFeedbackOptions {
  advisoryId: string;
  ecosystem?: string;
  send: FeedbackSender;
  onSent?: (reason: FeedbackReason) => void;
}

/** "Is this finding wrong?": collapsed by default, a reason is required, a comment is optional. */
export function renderFindingFeedback(opts: FindingFeedbackOptions): HTMLElement {
  const root = h('details', { class: 'feedback feedback-finding', 'data-feedback': 'finding' });
  const summary = h('summary', null, 'Is this finding wrong?');
  const groupName = uid('feedback-reason');
  const radios = FEEDBACK_REASONS.map((r) => {
    const id = uid('reason');
    const input = h('input', { type: 'radio', name: groupName, id, value: r, required: true }) as HTMLInputElement;
    return { r, input, el: h('div', { class: 'radio' }, input, h('label', { for: id }, FEEDBACK_REASON_LABEL[r])) };
  });
  const comment = commentInput('Anything else? (optional)');
  const status = statusBox();
  const submit = h('button', { type: 'submit', class: 'button' }, 'Send') as HTMLButtonElement;
  const form = h(
    'form',
    { class: 'feedback-form', novalidate: true },
    h('fieldset', null, h('legend', null, 'Why is it wrong?'), radios.map((x) => x.el)),
    comment.el,
    status.el,
    submit,
  ) as HTMLFormElement;
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const picked = radios.find((x) => x.input.checked)?.r;
    if (!picked) {
      status.error('Pick a reason first.');
      radios[0]!.input.focus();
      return;
    }
    status.clear();
    submit.disabled = true;
    const text = cleanFeedbackText(comment.input.value);
    const body: FeedbackBody = { kind: 'finding-wrong', advisoryId: opts.advisoryId, reason: picked, surface: 'finding', ...(opts.ecosystem ? { ecosystem: opts.ecosystem } : {}), ...(text ? { text } : {}) };
    opts.send(body).then(
      () => {
        root.replaceChildren(summary, thanks('Thanks. We will re-check this finding, and it helps everyone using this advisory.'));
        opts.onSent?.(picked);
      },
      (e: unknown) => {
        submit.disabled = false;
        status.error(e instanceof FeedbackError ? e.message : 'Your feedback could not be sent. Please try again.');
      },
    );
  });
  root.append(summary, form);
  return root;
}

export interface ReportFeedbackOptions {
  send: FeedbackSender;
  onSent?: (rating: 1 | -1) => void;
}

/** "Is this report useful?" thumbs up/down, then an optional one-line comment. */
export function renderReportFeedback(opts: ReportFeedbackOptions): HTMLElement {
  const root = h('section', { class: 'feedback feedback-report', 'data-feedback': 'report', 'aria-label': 'Feedback on this report' });
  const status = statusBox();
  let rating: 1 | -1 | null = null;
  const up = h('button', { type: 'button', class: 'button secondary', 'aria-pressed': 'false', 'data-rating': '1' }, 'Yes, useful') as HTMLButtonElement;
  const down = h('button', { type: 'button', class: 'button secondary', 'aria-pressed': 'false', 'data-rating': '-1' }, 'Not really') as HTMLButtonElement;
  const comment = commentInput('What would make it better? (optional)');
  const submit = h('button', { type: 'submit', class: 'button' }, 'Send feedback') as HTMLButtonElement;
  const more = h('form', { class: 'feedback-form', hidden: true }, comment.el, submit) as HTMLFormElement;
  const pick = (r: 1 | -1) => {
    rating = r;
    up.setAttribute('aria-pressed', String(r === 1));
    down.setAttribute('aria-pressed', String(r === -1));
    more.hidden = false;
    status.clear();
    comment.input.focus();
  };
  up.addEventListener('click', () => pick(1));
  down.addEventListener('click', () => pick(-1));
  more.addEventListener('submit', (ev) => {
    ev.preventDefault();
    if (rating === null) return;
    const r = rating;
    const text = cleanFeedbackText(comment.input.value);
    submit.disabled = true;
    opts.send({ kind: 'thumbs', rating: r, surface: 'report', ...(text ? { text } : {}) }).then(
      () => {
        root.replaceChildren(thanks(r === 1 ? 'Thanks! Glad it helps.' : 'Thanks for telling us. We read every answer.'));
        opts.onSent?.(r);
      },
      (e: unknown) => {
        submit.disabled = false;
        status.error(e instanceof FeedbackError ? e.message : 'Your feedback could not be sent. Please try again.');
      },
    );
  });
  root.append(h('p', { class: 'feedback-question' }, 'Is this report useful?'), h('div', { class: 'feedback-thumbs' }, up, down), more, status.el);
  return root;
}
