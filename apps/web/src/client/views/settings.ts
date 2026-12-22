/**
 * WP-140 `/settings`: one page, three plain sections plus People (members, invites, teams).
 *
 *   Notifications  one simple choice for a person: e-mail me about critical / critical and high / everything /
 *                  nothing. Saved on every team of the workspace (PUT /v1/teams/:id: e-mail to the members, from that
 *                  priority up), which is what a one-person workspace means by "me". Team routing (who hears about
 *                  what) is linked only when the workspace has more than one member or more than one team (QA N5).
 *   Due dates      days until a finding is due, per priority (each workspace sets its own;
 *                  GET/PUT /v1/settings/due-policy). Blank = no due date. Owners and admins save; others read.
 *   Account        name, e-mail, the connected GitHub, sign out.
 *   Your data      "Download my data" (GET /v1/data/export) and "Delete my account" (POST /v1/data/account-deletion,
 *                  typed confirmation, undo while the window is open). WP-141 switches those routes on in hosted; an
 *                  API that answers 404 gets "This is not switched on here".
 */
import { ACCOUNT_CONFIRMATION, ApiError, type AccountDeletion, type Connection, type Member, type PriorityTier, type Team } from '../../api/types.js';
import { fill, h, uid } from '../dom.js';
import { renderError } from '../errors.js';
import { formatDate, plural, PROVIDER_LABEL } from '../model.js';
import { busy, confirmAction, errorSlot, loading, modal, pageHeader, statusLine, type AppContext } from '../ui.js';
import { browserDownload, type Downloader } from './audit.js';
import { teamWithSettings } from './notifications.js';
import { emailConsentSetting } from '../emailConsent.js';
import type { DueDays, DuePolicySettings, EmailConsent } from '../../api/types.js';
import { ADD_REPO_PATH } from './addRepo.js';

export type EmailChoice = 'critical' | 'high' | 'all' | 'none';

export const EMAIL_CHOICES: readonly { value: EmailChoice; label: string }[] = [
  { value: 'critical', label: 'Critical problems only' },
  { value: 'high', label: 'Critical and high' },
  { value: 'all', label: 'Everything' },
  { value: 'none', label: 'Nothing' },
];

const THRESHOLD: Record<Exclude<EmailChoice, 'none'>, PriorityTier> = { critical: 'critical', high: 'high', all: 'low' };

/** The person's choice as the teams hold it; null when the teams disagree (team routing is in use). */
export function emailChoiceOf(teams: readonly Team[]): EmailChoice | null {
  if (!teams.length) return null;
  const each = teams.map((t): EmailChoice => {
    if (!t.channels.email) return 'none';
    return t.notifyThreshold === 'critical' ? 'critical' : t.notifyThreshold === 'high' ? 'high' : 'all';
  });
  return each.every((c) => c === each[0]) ? each[0]! : null;
}

/** The team with the person's choice applied (other channels kept; an e-mail list address becomes the members). */
export function teamWithChoice(t: Team, c: EmailChoice): Team {
  if (c === 'none') return teamWithSettings(t, { email: 'off', list: '', slack: t.channels.slack ?? '', threshold: t.notifyThreshold });
  return teamWithSettings(t, { email: 'members', list: '', slack: t.channels.slack ?? '', threshold: THRESHOLD[c] });
}

/** "Not switched on" for a 404 from the data-rights routes; else the usual explanation. */
function dataError(ctx: AppContext, e: unknown): HTMLElement {
  if (e instanceof ApiError && e.status === 404) {
    return h('div', { class: 'alert info', role: 'status' }, h('p', null, 'This is not switched on here. Ask whoever runs this installation.'));
  }
  return renderError(e);
}

export async function showSettings(ctx: AppContext, el: HTMLElement, opts: { download?: Downloader; onSignOut?: (trigger: HTMLElement) => void } = {}): Promise<void> {
  fill(el, pageHeader('Settings'), loading());
  const [teams, members, connections, consent, due] = await Promise.all([
    ctx.api.listTeams().catch(() => [] as Team[]),
    ctx.session.tenantId ? ctx.api.listMembers(ctx.session.tenantId).catch(() => [] as Member[]) : Promise.resolve([] as Member[]),
    ctx.api.listConnections().catch(() => [] as Connection[]),
    ctx.api.getEmailConsent().catch(() => null as EmailConsent | null),
    ctx.api.getDuePolicy().catch((e: unknown) => e),
  ]);
  if (!ctx.alive()) return;
  fill(
    el,
    pageHeader('Settings'),
    notificationsSection(ctx, teams, members, consent),
    dueDatesSection(ctx, due),
    accountSection(ctx, connections, opts.onSignOut),
    // People (members, invites and teams) is always reachable in a hosted workspace.
    ctx.session.user
      ? h(
          'section',
          { class: 'settings-section settings-row', 'aria-labelledby': 'members-title' },
          h('div', null, h('h2', { id: 'members-title' }, 'People'), h('p', null, `${plural(members.length || 1, 'person has', 'people have')} access to this workspace. Invite people, change roles and put people in teams.`)),
          h('a', { class: 'button', href: '/people' }, ctx.canManage ? 'Manage people and teams' : 'See people and teams'),
        )
      : null,
    dataSection(ctx, opts.download ?? browserDownload),
  );
}

function notificationsSection(ctx: AppContext, teams: Team[], members: Member[], consent: EmailConsent | null): HTMLElement {
  const name = uid('email-choice');
  const current = emailChoiceOf(teams);
  const radios = EMAIL_CHOICES.map((c) => {
    const id = uid('email');
    const input = h('input', { type: 'radio', name, id, value: c.value, checked: current === c.value, disabled: !ctx.canManage || !teams.length }) as HTMLInputElement;
    return h('div', { class: 'radio big-radio' }, input, h('label', { for: id }, c.label));
  });
  const errs = errorSlot();
  const status = statusLine();
  const save = h('button', { type: 'submit', class: 'button primary', disabled: !ctx.canManage || !teams.length }, 'Save');
  const form = h(
    'form',
    { class: 'email-choice', novalidate: true },
    h('fieldset', null, h('legend', null, 'E-mail me about'), radios),
    errs.el,
    status.el,
    h('div', { class: 'form-actions' }, save),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    errs.clear();
    status.clear();
    const picked = form.querySelector<HTMLInputElement>(`input[name="${name}"]:checked`)?.value as EmailChoice | undefined;
    if (!picked) return void status.set('Pick one of the choices first.', 'info');
    void busy(save, 'Saving…', async () => {
      for (const t of teams) {
        const saved = await ctx.api.updateTeam(teamWithChoice(t, picked));
        teams = teams.map((x) => (x.id === saved.id ? saved : x));
      }
    }).then(
      () => status.set(picked === 'none' ? 'Saved. We will not e-mail you about new problems.' : `Saved. We will e-mail you about ${EMAIL_CHOICES.find((c) => c.value === picked)!.label.toLowerCase()}.`),
      (err: unknown) => errs.show(err),
    );
  });
  const routing = teams.length > 1 || members.length > 1;
  return h(
    'section',
    { class: 'settings-section', 'aria-labelledby': 'notify-title' },
    h('h2', { id: 'notify-title' }, 'E-mail'),
    // The personal opt-in comes first; without it none of the e-mails below are sent to you.
    emailConsentSetting(ctx, consent),
    !teams.length ? h('p', { class: 'muted' }, 'You can choose this once your first scan has finished.') : null,
    teams.length && current === null ? h('p', { class: 'muted' }, 'Pick one, and we e-mail you the same way about every repository.') : null,
    !ctx.canManage ? h('p', { class: 'muted' }, 'Only owners and admins change these settings.') : null,
    form,
    routing ? h('p', null, h('a', { href: '/settings/notifications' }, 'Team routing: who hears about what')) : null,
  );
}

export const DUE_ROWS: readonly { key: keyof DueDays; label: string }[] = [
  { key: 'exploited', label: 'Exploited' },
  { key: 'critical', label: 'Critical' },
  { key: 'high', label: 'High' },
  { key: 'medium', label: 'Medium' },
  { key: 'low', label: 'Low' },
];
export const DUE_NOTE = 'Due date = first seen + these days. Changes apply to all findings at once.';
const MAX_DUE_DAYS = 3650;

const daysText = (n: number | null): string => (n === null ? 'No due date' : `${n} ${n === 1 ? 'day' : 'days'}`);

/** Form values to a policy, or the first problem in plain words. Blank = no due date (not for Exploited). */
export function readDueForm(values: Readonly<Record<keyof DueDays, string>>): { policy: DueDays } | { error: string } {
  const out: Partial<Record<keyof DueDays, number | null>> = {};
  for (const { key, label } of DUE_ROWS) {
    const raw = values[key].trim();
    if (!raw) {
      if (key === 'exploited') return { error: 'Exploited needs a number of days: exploited problems always have a due date.' };
      out[key] = null;
      continue;
    }
    const n = Number(raw);
    if (!/^\d+$/.test(raw) || !Number.isInteger(n) || n < 1 || n > MAX_DUE_DAYS) return { error: `${label}: enter a whole number of days from 1 to ${MAX_DUE_DAYS}, or leave it blank for no due date.` };
    out[key] = n;
  }
  return { policy: out as DueDays };
}

function dueDatesSection(ctx: AppContext, loaded: DuePolicySettings | unknown): HTMLElement {
  const head = [h('h2', { id: 'due-title' }, 'Due dates'), h('p', { class: 'hint' }, DUE_NOTE)];
  const section = (...body: (HTMLElement | null)[]) => h('section', { class: 'settings-section due-dates', 'aria-labelledby': 'due-title' }, ...head, ...body);
  if (!loaded || typeof loaded !== 'object' || !('policy' in loaded)) return section(renderError(loaded, 'The due dates could not be loaded.'));
  let settings = loaded as DuePolicySettings;
  if (!ctx.canManage) {
    return section(
      h('dl', { class: 'account-facts due-facts' }, DUE_ROWS.map((r) => h('div', null, h('dt', null, r.label), h('dd', null, daysText(settings.policy[r.key]))))),
      h('p', { class: 'muted' }, 'Only owners and admins change these settings.'),
    );
  }
  const inputs = new Map<keyof DueDays, HTMLInputElement>();
  const fields = DUE_ROWS.map((r) => {
    const id = uid(`due-${r.key}`);
    const v = settings.policy[r.key];
    const input = h('input', {
      type: 'number', id, name: r.key, min: '1', max: String(MAX_DUE_DAYS), step: '1', inputmode: 'numeric',
      value: v === null ? '' : String(v), required: r.key === 'exploited', ...(r.key === 'exploited' ? {} : { placeholder: 'No due date' }),
    }) as HTMLInputElement;
    inputs.set(r.key, input);
    return h('div', { class: 'field due-field' }, h('label', { for: id }, `${r.label} (days)`), input);
  });
  const errs = errorSlot();
  const status = statusLine();
  const save = h('button', { type: 'submit', class: 'button primary' }, 'Save');
  const form = h('form', { class: 'due-form', novalidate: true }, h('fieldset', null, h('legend', { class: 'visually-hidden' }, 'Days until due, per priority'), fields), errs.el, status.el, h('div', { class: 'form-actions' }, save));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    errs.clear();
    status.clear();
    const read = readDueForm(Object.fromEntries(DUE_ROWS.map((r) => [r.key, inputs.get(r.key)!.value])) as Record<keyof DueDays, string>);
    if ('error' in read) return void status.set(read.error, 'info');
    void busy(save, 'Saving…', () => ctx.api.setDuePolicy(read.policy)).then(
      (s) => {
        settings = s;
        for (const r of DUE_ROWS) inputs.get(r.key)!.value = s.policy[r.key] === null ? '' : String(s.policy[r.key]);
        status.set('Saved. Every finding now uses these due dates.');
      },
      (err: unknown) => errs.show(err),
    );
  });
  return section(form);
}

function accountSection(ctx: AppContext, connections: Connection[], onSignOut?: (trigger: HTMLElement) => void): HTMLElement {
  const u = ctx.session.user;
  const errs = errorSlot();
  const hosts = connections.filter((c) => c.provider !== 'generic');
  const list = h('div', { class: 'connected' });
  const drawConnections = () => {
    fill(
      list,
      hosts.length
        ? h(
            'ul',
            { class: 'plain-list' },
            hosts.map((c) => {
              const remove = h('button', { type: 'button', class: 'button subtle small', 'aria-label': c.provider === 'github' ? `Disconnect GitHub installation ${c.account}` : `Disconnect ${PROVIDER_LABEL[c.provider]}` }, 'Disconnect');
              remove.addEventListener('click', () => {
                void confirmAction({
                  title: `Disconnect ${PROVIDER_LABEL[c.provider]}?`,
                  text: `We stop reading the repositories this connection gives us, and delete what we stored to read them. Their reports stay. To remove our access completely, also ${c.provider === 'github' ? 'uninstall the app on GitHub' : 'revoke the token there'}.`,
                  confirm: 'Disconnect',
                  returnFocus: remove,
                }).then(async (yes) => {
                  if (!yes) return;
                  errs.clear();
                  try {
                    await ctx.api.deleteConnection(c.id);
                    connections = connections.filter((x) => x.id !== c.id);
                    hosts.splice(hosts.indexOf(c), 1);
                    ctx.announce(`${PROVIDER_LABEL[c.provider]} is disconnected.`);
                    drawConnections();
                  } catch (e) {
                    errs.show(e);
                  }
                });
              });
              return h('li', null, h('span', null, `${PROVIDER_LABEL[c.provider]}, ${c.provider === 'github' ? `installation ${c.account}, ` : c.host ? `${c.host.replace(/^https:\/\//, '')}, ` : ''}connected ${formatDate(c.createdAt)}`), ctx.canManage ? remove : null);
            }),
          )
        : h('p', null, 'Not connected. ', ctx.canManage ? h('a', { href: ADD_REPO_PATH }, 'Give read access to your repositories') : null),
    );
  };
  drawConnections();
  const signOut = h('button', { type: 'button', class: 'button', 'data-sign-out': '' }, 'Sign out');
  if (onSignOut) signOut.addEventListener('click', () => onSignOut(signOut));
  return h(
    'section',
    { class: 'settings-section', 'aria-labelledby': 'account-title' },
    h('h2', { id: 'account-title' }, 'Account'),
    h(
      'dl',
      { class: 'account-facts' },
      h('div', null, h('dt', null, 'Name'), h('dd', null, u?.displayName || '—')),
      h('div', null, h('dt', null, 'E-mail'), h('dd', null, u?.email || '—')),
      h('div', null, h('dt', null, 'GitHub'), h('dd', null, list)),
    ),
    errs.el,
    onSignOut ? h('p', null, signOut) : null,
  );
}

function dataSection(ctx: AppContext, download: Downloader): HTMLElement {
  const out = h('div', { class: 'data-status', 'aria-live': 'polite' });
  const status = statusLine();
  const dl = h('button', { type: 'button', class: 'button' }, 'Download my data');
  dl.addEventListener('click', () => {
    fill(out);
    status.clear();
    void busy(dl, 'Preparing…', () => ctx.api.downloadMyData()).then(
      (f) => {
        download(f.name, f.type, f.data);
        status.set(`Downloaded ${f.name}.`);
      },
      (e: unknown) => fill(out, dataError(ctx, e)),
    );
  });
  const del = h('button', { type: 'button', class: 'button danger-outline' }, 'Delete my account');
  const pending = h('div', { class: 'deletion' });
  const showPending = (d: AccountDeletion | null) => {
    if (!d || d.status !== 'pending') return fill(pending);
    const undo = h('button', { type: 'button', class: 'button' }, 'Keep my account');
    undo.addEventListener('click', () =>
      void busy(undo, 'Cancelling…', () => ctx.api.cancelAccountDeletion()).then(
        () => {
          showPending(null);
          del.hidden = false;
          status.set('Your account will not be deleted.');
        },
        (e: unknown) => fill(out, dataError(ctx, e)),
      ),
    );
    del.hidden = true;
    fill(pending, h('div', { class: 'alert warn', role: 'status' }, h('p', null, `Your account will be deleted on ${formatDate(d.executeAfter)}. Until then you can change your mind.`), undo));
  };
  del.addEventListener('click', () => {
    fill(out);
    status.clear();
    confirmDelete(del).then((yes) => {
      if (!yes) return;
      void busy(del, 'Deleting…', () => ctx.api.requestAccountDeletion()).then(
        (d) => {
          showPending(d);
          ctx.announce('Your account is scheduled for deletion.');
        },
        (e: unknown) => fill(out, dataError(ctx, e)),
      );
    }, () => undefined);
  });
  // Show a deletion that is already scheduled; a 404 here only means the routes are not on yet.
  void ctx.api.getAccountDeletion().then(
    (d) => ctx.alive() && showPending(d),
    () => undefined,
  );
  // What we read from the workspace's repositories, as a file (owners and admins; the API checks too).
  const log = h('button', { type: 'button', class: 'button' }, 'Download the access log');
  const logOut = h('div', { class: 'data-status', 'aria-live': 'polite' });
  const logStatus = statusLine();
  log.addEventListener('click', () => {
    fill(logOut);
    logStatus.clear();
    void busy(log, 'Preparing…', () => ctx.api.downloadAccessLog()).then(
      (f) => {
        download(f.name, f.type, f.data);
        logStatus.set(`Downloaded ${f.name}.`);
      },
      (e: unknown) => fill(logOut, dataError(ctx, e)),
    );
  });
  return h(
    'section',
    { class: 'settings-section', id: 'your-data', 'aria-labelledby': 'data-title' },
    h('h2', { id: 'data-title' }, 'Your data'),
    h('p', null, 'Download a copy of everything we hold about you and this workspace, or delete your account.'),
    h('div', { class: 'form-actions start' }, dl, del),
    pending,
    status.el,
    out,
    ctx.canManage
      ? h('div', { class: 'access-log' }, h('h3', { id: 'access-log-title' }, 'Access log'), h('p', null, 'What we read from your repositories, and when (the latest 1,000 entries).'), h('div', { class: 'form-actions start' }, log), logStatus.el, logOut)
      : null,
  );
}

/** Asks to type "delete my account" before anything is deleted. */
function confirmDelete(trigger: HTMLElement): Promise<boolean> {
  return new Promise((resolve) => {
    let decided = false;
    const id = uid('confirm-delete');
    const input = h('input', { type: 'text', id, autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement;
    const yes = h('button', { type: 'submit', class: 'button danger', disabled: true }, 'Delete my account');
    const no = h('button', { type: 'button', class: 'button subtle' }, 'Cancel');
    input.addEventListener('input', () => (yes.disabled = input.value.trim().toLowerCase() !== ACCOUNT_CONFIRMATION));
    const form = h(
      'form',
      { novalidate: true, class: 'confirm-delete' },
      h('p', null, 'We delete your account and what we hold about you after 7 days. Until then you can change your mind. Workspaces you share with others stay with them.'),
      h('div', { class: 'field' }, h('label', { for: id }, `Type "${ACCOUNT_CONFIRMATION}" to confirm`), input),
      h('div', { class: 'form-actions' }, no, yes),
    );
    const decide = (v: boolean) => {
      if (decided) return;
      decided = true;
      resolve(v);
      m.close();
    };
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      if (!yes.disabled) decide(true);
    });
    no.addEventListener('click', () => decide(false));
    const m = modal('Delete your account?', form, { returnFocus: trigger, onClose: () => decide(false) });
    input.focus();
  });
}
