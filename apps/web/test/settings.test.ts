// @vitest-environment happy-dom
/**
 * WP-140 `/settings`: Notifications (one simple choice for a person; team routing only with more than one member or
 * team, QA N5), Account (name, e-mail, GitHub, sign out), Your data (download, delete with typed confirmation and
 * undo, "Not available yet" when the API answers 404), Members only with more than one member.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { sampleTeam } from '@cvecatcher/contracts/fakes';
import { MockApiClient, type MockApiOptions } from '../src/api/mock.js';
import type { ApiClient, Team } from '../src/api/types.js';
import { mountApp, type MountedApp, type MountOptions } from '../src/client/app.js';
import { ALL_FLAGS_OFF } from './flag-sets.js';
import { DUE_NOTE, EMAIL_CHOICES, emailChoiceOf, readDueForm, teamWithChoice } from '../src/client/views/settings.js';

const T0 = Date.parse('2026-12-03T09:00:00.000Z');
let root: HTMLElement;
let app: MountedApp | undefined;
let redirects: string[];
let blobs: Blob[];

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
  redirects = [];
  blobs = [];
  vi.spyOn(URL, 'createObjectURL').mockImplementation((b: Blob | MediaSource) => (blobs.push(b as Blob), 'blob:mock'));
  vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  vi.restoreAllMocks();
  document.body.replaceChildren();
});

const one = (id: string) => sampleTeam(id, { tenantId: 't-acme', channels: { email: 'members' }, notifyThreshold: 'high' });
const mock = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect'], now: () => T0, flags: ALL_FLAGS_OFF, world: 'new', teams: [one('everyone')], ...o });
async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
}
async function start(api: ApiClient, path = '/settings', extra: Partial<MountOptions> = {}): Promise<MountedApp> {
  app = mountApp(root, api, { path, history: false, listen: false, now: () => T0, setTimeout: () => 0, redirect: (u) => redirects.push(u), ...extra });
  await app.ready;
  await settle();
  return app;
}
const all = (sel: string) => [...document.querySelectorAll<HTMLElement>(sel)];
const text = (sel = 'main') => document.querySelector(sel)?.textContent ?? '';
const button = (name: string, scope: ParentNode = document) => [...scope.querySelectorAll<HTMLButtonElement>('button')].find((b) => (b.getAttribute('aria-label') ?? b.textContent!.trim()) === name);
async function click(el: HTMLElement | undefined): Promise<void> {
  if (!el) throw new Error('nothing to click');
  el.click();
  await settle();
}
const radio = (label: string) => {
  const l = all('.email-choice label').find((x) => x.textContent === label)!;
  return document.getElementById(l.getAttribute('for')!) as HTMLInputElement;
};

describe('due dates (each workspace sets its own)', () => {
  const dueInput = (label: string) => {
    const l = all('.due-form label').find((x) => x.textContent === `${label} (days)`)!;
    return document.getElementById(l.getAttribute('for')!) as HTMLInputElement;
  };
  const submitDue = async () => {
    document.querySelector<HTMLFormElement>('.due-form')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
  };

  it('reads the form: whole days 1..3650, blank = no due date, Exploited required', () => {
    const v = { exploited: '2', critical: '7', high: '30', medium: '90', low: '' };
    expect(readDueForm(v)).toEqual({ policy: { exploited: 2, critical: 7, high: 30, medium: 90, low: null } });
    expect(readDueForm({ ...v, exploited: ' ' })).toEqual({ error: expect.stringContaining('Exploited needs a number of days') });
    for (const bad of ['0', '3651', '1.5', '-3', 'abc', '1e2']) expect(readDueForm({ ...v, high: bad }), bad).toEqual({ error: expect.stringContaining('High: enter a whole number') });
  });

  it('an owner sees one number field per row with the note, and saves; the summary then reports the new policy', async () => {
    const api = mock();
    await start(api);
    expect(text('.due-dates h2')).toBe('Due dates');
    expect(text('.due-dates')).toContain(DUE_NOTE);
    expect(DUE_NOTE).toBe('Due date = first seen + these days. Changes apply to all findings at once.');
    expect(all('.due-form label').map((l) => l.textContent)).toEqual(['Exploited (days)', 'Critical (days)', 'High (days)', 'Medium (days)', 'Low (days)']);
    expect(all('.due-form input').every((i) => (i as HTMLInputElement).type === 'number')).toBe(true);
    expect([dueInput('Exploited').value, dueInput('Critical').value, dueInput('High').value, dueInput('Medium').value, dueInput('Low').value]).toEqual(['2', '7', '30', '90', '']);
    dueInput('Critical').value = '14';
    dueInput('Medium').value = '';
    dueInput('Low').value = '365';
    await submitDue();
    expect(text('.due-form [role="status"]')).toBe('Saved. Every finding now uses these due dates.');
    expect(api.calls).toContain('setDuePolicy {"exploited":2,"critical":14,"high":30,"medium":null,"low":365}');
    expect((await api.getDuePolicy()).policy).toEqual({ exploited: 2, critical: 14, high: 30, medium: null, low: 365 });
    expect((await api.getReportSummary()).duePolicy).toEqual({ exploited: 2, critical: 14, high: 30, medium: null, low: 365 });
  });

  it('an invalid value is explained and nothing is saved', async () => {
    const api = mock();
    await start(api);
    dueInput('Exploited').value = '';
    await submitDue();
    expect(text('.due-form [role="status"]')).toContain('Exploited needs a number of days');
    dueInput('Exploited').value = '2';
    dueInput('High').value = '9999';
    await submitDue();
    expect(text('.due-form [role="status"]')).toContain('High: enter a whole number of days from 1 to 3650');
    expect(api.calls.some((c) => c.startsWith('setDuePolicy'))).toBe(false);
  });

  it('members and viewers read the days as text, with no Save', async () => {
    const api = mock({ role: 'member' });
    api.duePolicy = { exploited: 3, critical: 10, high: 1, medium: null, low: null };
    await start(api);
    expect(document.querySelector('.due-form')).toBeNull();
    expect(all('.due-facts div').map((d) => d.textContent)).toEqual(['Exploited3 days', 'Critical10 days', 'High1 day', 'MediumNo due date', 'LowNo due date']);
    expect(text('.due-dates')).toContain('Only owners and admins change these settings.');
  });
});

describe('the notification choice', () => {
  it('maps the teams to one choice, and one choice onto every team (other channels kept)', () => {
    const t = (email: string | undefined, notifyThreshold: Team['notifyThreshold']): Team => sampleTeam('x', { channels: { ...(email ? { email } : {}), slack: '#x' }, notifyThreshold });
    expect(emailChoiceOf([])).toBeNull();
    expect(emailChoiceOf([t('members', 'critical')])).toBe('critical');
    expect(emailChoiceOf([t('members', 'high'), t('list@x.example', 'high')])).toBe('high');
    expect(emailChoiceOf([t('members', 'low')])).toBe('all');
    expect(emailChoiceOf([t('members', 'medium')])).toBe('all');
    expect(emailChoiceOf([t(undefined, 'high')])).toBe('none');
    expect(emailChoiceOf([t('members', 'high'), t(undefined, 'high')])).toBeNull();
    expect(teamWithChoice(t('list@x.example', 'medium'), 'critical')).toMatchObject({ channels: { email: 'members', slack: '#x' }, notifyThreshold: 'critical' });
    expect(teamWithChoice(t('members', 'medium'), 'all').notifyThreshold).toBe('low');
    expect(teamWithChoice(t('members', 'medium'), 'none').channels).toEqual({ slack: '#x' });
    expect(EMAIL_CHOICES.map((c) => c.label)).toEqual(['Critical problems only', 'Critical and high', 'Everything', 'Nothing']);
  });

  it('a person alone: "E-mail me about" with four choices, saved on every team, no team routing', async () => {
    const api = mock();
    const update = vi.spyOn(api, 'updateTeam');
    await start(api);
    expect(text('h1')).toBe('Settings');
    expect(all('main h2').map((h) => h.textContent)).toEqual(['E-mail', 'Due dates', 'Account', 'People', 'Your data']);
    expect(text('.email-choice legend')).toBe('E-mail me about');
    expect(radio('Critical and high').checked).toBe(true);
    expect(text()).not.toContain('Team routing');
    expect(text()).not.toMatch(/routed to teams|Unassigned/);
    radio('Nothing').checked = true;
    document.querySelector<HTMLFormElement>('.email-choice')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
    expect(update).toHaveBeenCalledTimes(1);
    expect(update.mock.calls[0]![0].channels.email).toBeUndefined();
    expect(text('.email-choice [role="status"]')).toBe('Saved. We will not e-mail you about new problems.');
    radio('Critical problems only').checked = true;
    document.querySelector<HTMLFormElement>('.email-choice')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
    expect(update.mock.calls[1]![0]).toMatchObject({ channels: { email: 'members' }, notifyThreshold: 'critical' });
    expect(text('.email-choice [role="status"]')).toBe('Saved. We will e-mail you about critical problems only.');
  });

  it('more than one team: the choice is saved on all of them, and team routing is linked', async () => {
    const api = mock({ teams: [one('data'), one('platform'), one('unassigned')] });
    const update = vi.spyOn(api, 'updateTeam');
    await start(api);
    expect(document.querySelector('main a[href="/settings/notifications"]')!.textContent).toBe('Team routing: who hears about what');
    radio('Everything').checked = true;
    document.querySelector<HTMLFormElement>('.email-choice')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
    expect(update.mock.calls.map((c) => [c[0].id, c[0].notifyThreshold])).toEqual([['data', 'low'], ['platform', 'low'], ['unassigned', 'low']]);
  });

  it('more than one member: team routing is linked even with one team; People is shown', async () => {
    await start(mock({ world: 'demo', teams: [one('everyone')] }));
    expect(document.querySelector('main a[href="/settings/notifications"]')).toBeTruthy();
    expect(all('main h2').map((h) => h.textContent)).toEqual(['E-mail', 'Due dates', 'Account', 'People', 'Your data']);
    expect(text('main')).toContain('3 people have access to this workspace.');
    expect(document.querySelector('main a[href="/people"]')).toBeTruthy();
  });

  it('no teams yet (before the first scan): says when it can be chosen; nothing to save', async () => {
    await start(mock({ teams: [] }));
    expect(text()).toContain('You can choose this once your first scan has finished.');
    expect(button('Save')!.disabled).toBe(true);
  });

  it('a member sees the choice but cannot change it', async () => {
    await start(mock({ role: 'member' }));
    expect(text()).toContain('Only owners and admins change these settings.');
    expect(button('Save')!.disabled).toBe(true);
  });
});

describe('account', () => {
  it('name, e-mail, the connected GitHub, and sign out', async () => {
    const api = mock();
    await api.finishConnection({ installationId: '4242', code: 'c' });
    await start(api, '/settings');
    const facts = all('section[aria-labelledby="account-title"] dl > div').map((d) => [d.querySelector('dt')!.textContent, d.querySelector('dd')!.textContent]);
    expect(facts[0]).toEqual(['Name', 'You']);
    expect(facts[1]).toEqual(['E-mail', 'you@acme.example']);
    expect(facts[2]![1]).toContain('GitHub, installation 4242, connected 3 Dec 2026');
    expect(button('Disconnect GitHub installation 4242')).toBeTruthy();
    await click(button('Sign out', document.querySelector('main')!));
    expect(api.calls).toContain('signOut');
    expect(redirects).toEqual(['/sign-in']);
  });

  it('no GitHub yet: says so and links the add-repo screen', async () => {
    await start(mock());
    expect(text('.connected')).toBe('Not connected. Give read access to your repositories');
    expect(document.querySelector('.connected a')!.getAttribute('href')).toBe('/repos/add');
  });
});

describe('your data', () => {
  it('"Download my data" downloads the export as a file', async () => {
    const api = mock();
    await start(api);
    await click(button('Download my data'));
    expect(api.calls).toContain('downloadMyData');
    expect(blobs).toHaveLength(1);
    expect(JSON.parse(await blobs[0]!.text())).toMatchObject({ workspace: 't-acme' });
    expect(text('#your-data [role="status"]')).toBe('Downloaded cvecatcher-export-t-acme.json.');
  });

  it('"Download the access log" downloads what we read as a file (owners and admins only)', async () => {
    const api = mock();
    await start(api);
    expect(text('#your-data h3')).toBe('Access log');
    await click(button('Download the access log'));
    expect(api.calls).toContain('downloadAccessLog');
    expect(blobs).toHaveLength(1);
    expect(await blobs[0]!.text()).toContain('at,repository,what,why');
    expect(text('#your-data .access-log [role="status"]')).toBe('Downloaded access-log.csv.');
  });

  it('a viewer does not see the access log', async () => {
    await start(mock({ role: 'viewer' }));
    expect(button('Download the access log')).toBeUndefined();
    expect(button('Download my data')).toBeDefined();
  });

  it('"Delete my account" needs "delete my account" typed; then it is scheduled and can be undone', async () => {
    const api = mock();
    await start(api);
    await click(button('Delete my account'));
    const dialog = document.querySelector<HTMLElement>('.dialog')!;
    expect(dialog.querySelector('h2')!.textContent).toBe('Delete your account?');
    const confirm = button('Delete my account', dialog)!;
    expect(confirm.disabled).toBe(true);
    const input = dialog.querySelector<HTMLInputElement>('input')!;
    input.value = 'delete my acc';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    expect(confirm.disabled).toBe(true);
    input.value = 'Delete my account';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    expect(confirm.disabled).toBe(false);
    await click(confirm);
    expect(api.calls).toContain('requestAccountDeletion');
    expect(text('#your-data .alert')).toContain('Your account will be deleted on 10 Dec 2026. Until then you can change your mind.');
    expect(button('Delete my account', document.querySelector('main')!)!.hidden).toBe(true);
    await click(button('Keep my account'));
    expect(api.calls).toContain('cancelAccountDeletion');
    expect(text('#your-data [role="status"]')).toBe('Your account will not be deleted.');
    expect(button('Delete my account', document.querySelector('main')!)!.hidden).toBe(false);
  });

  it('cancelling the confirmation deletes nothing', async () => {
    const api = mock();
    await start(api);
    await click(button('Delete my account'));
    await click(button('Cancel', document.querySelector('.dialog')!));
    expect(api.calls).not.toContain('requestAccountDeletion');
    expect(document.querySelector('.dialog')).toBeNull();
  });

  it('a deletion already scheduled shows on arrival', async () => {
    const api = mock();
    await api.requestAccountDeletion();
    await start(api);
    expect(text('#your-data .alert')).toContain('Your account will be deleted on');
    expect(button('Keep my account')).toBeTruthy();
  });

  it('the API answers 404 (not switched on): says so and who to ask', async () => {
    const api = mock({ dataRights: false });
    await start(api, '/settings');
    expect(text('#your-data')).not.toContain('not switched on'); // nothing alarming before a click
    await click(button('Download my data'));
    expect(text('#your-data')).toContain('This is not switched on here. Ask whoever runs this installation.');
    expect(blobs).toHaveLength(0);
    await click(button('Delete my account'));
    const dialog = document.querySelector<HTMLElement>('.dialog')!;
    const input = dialog.querySelector<HTMLInputElement>('input')!;
    input.value = 'delete my account';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await click(button('Delete my account', dialog));
    expect(text('#your-data')).toContain('This is not switched on here.');
    expect(text('#your-data')).not.toMatch(/404|not_found/);
  });

  it('/settings#your-data and the old /account address open this page', async () => {
    await start(mock(), '/account');
    expect(app!.path).toBe('/settings');
    expect(document.getElementById('your-data')).toBeTruthy();
  });
});

describe('no plan or billing words', () => {
  it('Settings, Repositories and the add screen say limits plainly', async () => {
    for (const p of ['/settings', '/repos', '/repos/add', '/members']) {
      app?.destroy();
      await start(mock(), p);
      const t = document.body.textContent!;
      expect(t, p).not.toMatch(/Free plan|No credit card|including billing|\bbilling\b|\bplans?\b(?! to)|Dashboard/i);
    }
  });
});
