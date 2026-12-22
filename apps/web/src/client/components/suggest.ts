/**
 * WP-115 "Suggest a feature / report a problem": a small dialog from the footer. Sent with POST /v1/feedback kind
 * "suggestion" (ApiClient.sendSuggestion falls back to a tagged comment while the api does not take that kind yet;
 * TODO(WP-116)). Text only: we ask people to leave out names, emails and code, and the api redacts them too.
 */
import type { ApiClient, Suggestion } from '../../api/types.js';
import { h, uid } from '../dom.js';
import { busy, errorSlot, modal } from '../ui.js';

export const SUGGESTION_MAX = 1000;

export function openSuggestDialog(o: {
  api: Pick<ApiClient, 'sendSuggestion'>;
  trigger?: HTMLElement | null;
  announce?: (m: string) => void;
  /** "Report this problem" opens the form on "Report a problem" with the text filled in. */
  prefill?: { topic: Suggestion['topic']; text: string };
}): { close(): void } {
  const group = uid('topic');
  const radio = (value: Suggestion['topic'], label: string, checked: boolean) => {
    const id = uid('topic');
    return h('div', { class: 'radio' }, h('input', { type: 'radio', name: group, id, value, checked }), h('label', { for: id }, label));
  };
  const textId = uid('suggest-text');
  const text = h('textarea', { id: textId, name: 'text', rows: 5, maxlength: SUGGESTION_MAX, required: true, 'aria-describedby': `${textId}-hint` }) as HTMLTextAreaElement;
  if (o.prefill) text.value = o.prefill.text.slice(0, SUGGESTION_MAX);
  const errs = errorSlot();
  const status = h('p', { class: 'form-status', role: 'status', 'aria-live': 'polite' });
  const submit = h('button', { type: 'submit', class: 'button primary' }, 'Send') as HTMLButtonElement;
  const form = h(
    'form',
    { class: 'suggest-form', novalidate: true },
    h('fieldset', null, h('legend', null, 'What is it about?'), radio('suggestion', 'Suggest a feature', o.prefill?.topic !== 'problem'), radio('problem', 'Report a problem', o.prefill?.topic === 'problem')),
    h('div', { class: 'field' }, h('label', { for: textId }, 'Tell us more'), text, h('p', { class: 'hint', id: `${textId}-hint` }, 'What did you expect, and what happened? Please leave out names, emails and code.')),
    errs.el,
    status,
    h('div', { class: 'form-actions' }, submit),
  ) as HTMLFormElement;
  const m = modal('Suggest a feature or report a problem', form, { returnFocus: o.trigger ?? null });
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    errs.clear();
    const body = text.value.replace(/\s+/g, ' ').trim().slice(0, SUGGESTION_MAX);
    if (!body) {
      status.className = 'form-status alert error';
      status.textContent = 'Write a few words first.';
      text.focus();
      return;
    }
    const topic = (form.querySelector<HTMLInputElement>(`input[name="${group}"]:checked`)?.value === 'problem' ? 'problem' : 'suggestion') as Suggestion['topic'];
    void busy(submit, 'Sending…', () => o.api.sendSuggestion({ topic, text: body })).then(
      () => {
        form.replaceChildren(h('p', { class: 'feedback-thanks', role: 'status' }, topic === 'problem' ? 'Thanks. We look at every problem report.' : 'Thanks. We read every suggestion.'), h('div', { class: 'form-actions' }, h('button', { type: 'button', class: 'button', onclick: () => m.close() }, 'Close')));
        o.announce?.('Sent. Thank you.');
      },
      (err: unknown) => errs.show(err),
    );
  });
  text.focus();
  return m;
}
