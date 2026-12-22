/**
 * The e-mail opt-in ("set email on if they sign up to receive reminders else only the mandatory
 * emails"). Default off. One unticked checkbox, in two places:
 * - a one-time card on the first signed-in screen (one line and Save), until the person saved a choice once (GET
 *   /v1/email-consent `asked`); saving it unticked counts as "no" and the card does not come back;
 * - Settings → Notifications, to turn it on or off later (saved on change).
 * The API stores the time of the choice. Sign-in links, account security notices, data-rights receipts and invitations
 * someone sends you are not affected: those always arrive.
 */
import type { EmailConsent } from '../api/types.js';
import { fill, h, uid } from './dom.js';
import { busy, errorSlot, statusLine, type AppContext } from './ui.js';

export const EMAIL_CONSENT_LABEL = 'E-mail me reminders, repository alerts and the weekly summary.';
export const EMAIL_CONSENT_CARD_TITLE = 'E-mail from cvecatcher';
/** What still arrives without the opt-in (shown under the checkbox in Settings). */
export const MANDATORY_EMAIL_NOTE = 'Without it we only send what we must: sign-in links, notices about your account and your data, and invitations someone sends you.';

function checkbox(checked: boolean): { el: HTMLElement; input: HTMLInputElement } {
  const id = uid('email-consent');
  const input = h('input', { type: 'checkbox', id, name: 'email-consent', checked, 'data-email-consent': '' }) as HTMLInputElement;
  return { input, el: h('div', { class: 'choice' }, input, h('label', { for: id }, EMAIL_CONSENT_LABEL)) };
}

/**
 * The one-time card. Renders nothing when the person already answered, or when the request fails (never throws).
 * `onAnswered` lets the shell stop asking for the rest of the session.
 */
export async function renderEmailConsentCard(ctx: AppContext, slot: HTMLElement, onAnswered: () => void = () => undefined): Promise<void> {
  fill(slot);
  let consent: EmailConsent;
  try {
    consent = await ctx.api.getEmailConsent();
  } catch {
    return;
  }
  if (!ctx.alive()) return;
  if (consent.asked) return void onAnswered();
  const box = checkbox(false); // unticked: opt-in, never pre-selected
  const errs = errorSlot();
  const save = h('button', { type: 'submit', class: 'button primary small' }, 'Save');
  const form = h(
    'form',
    { class: 'feedback-card email-consent-card', 'aria-labelledby': 'email-consent-title', novalidate: true },
    h('h2', { id: 'email-consent-title', class: 'visually-hidden' }, EMAIL_CONSENT_CARD_TITLE),
    box.el,
    errs.el,
    h('p', { class: 'actions' }, save),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    errs.clear();
    const on = box.input.checked;
    void busy(save, 'Saving…', () => ctx.api.setEmailConsent(on)).then(
      () => {
        fill(slot);
        onAnswered();
        ctx.announce(on ? 'Saved. We will e-mail you reminders, alerts and the weekly summary.' : 'Saved. We will only send the e-mails we must.');
      },
      (err: unknown) => errs.show(err),
    );
  });
  fill(slot, form);
}

/** Settings → Notifications: the same checkbox, saved as soon as it changes. */
export function emailConsentSetting(ctx: AppContext, consent: EmailConsent | null): HTMLElement {
  const box = checkbox(consent?.optedIn === true);
  const errs = errorSlot();
  const status = statusLine();
  if (!consent) box.input.disabled = true;
  box.input.addEventListener('change', () => {
    errs.clear();
    status.clear();
    const on = box.input.checked;
    box.input.disabled = true;
    ctx.api.setEmailConsent(on).then(
      (c) => {
        box.input.checked = c.optedIn;
        status.set(c.optedIn ? 'Saved. We will e-mail you reminders, alerts and the weekly summary.' : 'Saved. We will only send the e-mails we must.');
      },
      (err: unknown) => {
        box.input.checked = !on;
        errs.show(err);
      },
    ).finally(() => { box.input.disabled = false; });
  });
  return h(
    'div',
    { class: 'email-consent-setting' },
    box.el,
    h('p', { class: 'muted' }, MANDATORY_EMAIL_NOTE),
    !consent ? h('p', { class: 'muted' }, 'This setting could not be loaded. Reload the page to try again.') : null,
    errs.el,
    status.el,
  );
}
