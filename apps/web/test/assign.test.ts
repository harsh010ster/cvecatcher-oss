// @vitest-environment happy-dom
/**
 * "Assign" is its own action (row, selection, finding page) with Team | Person tabs and Unassign;
 * Manage keeps only the decisions. Findings has an "Assigned to" filter and an Assigned column. "Assigned to me" in the
 * menu lists findings assigned to me or my teams, with a count of new assignments that opening the view resets.
 * People (Settings) manages teams: create, rename, delete, add and remove people.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MockApiClient, mockPersonRef, type MockApiOptions } from '../src/api/mock.js';
import type { ApiClient } from '../src/api/types.js';
import { mountApp, type MountedApp } from '../src/client/app.js';

const T0 = Date.parse('2026-12-04T09:00:00.000Z');
let root: HTMLElement;
let app: MountedApp | undefined;
let clock = T0;

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
  clock = T0;
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  vi.restoreAllMocks();
  document.body.replaceChildren();
});

const mock = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect', 'watch', 'fix'], now: () => clock, ...o });
async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
}
async function start(api: ApiClient, path = '/'): Promise<MountedApp> {
  app = mountApp(root, api, { path, history: false, listen: false, now: () => clock, setTimeout: () => 0, redirect: () => undefined });
  await app.ready;
  await settle();
  return app;
}
const all = (sel: string) => [...document.querySelectorAll<HTMLElement>(sel)];
const text = (sel = 'main') => document.querySelector(sel)?.textContent ?? '';
function button(name: string | RegExp, scope: ParentNode = document): HTMLButtonElement {
  const b = [...scope.querySelectorAll<HTMLButtonElement>('button')].find((x) => {
    const label = x.getAttribute('aria-label') ?? x.textContent!.trim();
    return typeof name === 'string' ? label === name : name.test(label);
  });
  if (!b) throw new Error(`no button ${name}`);
  return b;
}
function labelled<T extends HTMLElement = HTMLInputElement>(label: string, scope: ParentNode = document): T {
  const l = [...scope.querySelectorAll('label')].find((x) => x.textContent!.trim() === label);
  if (!l) throw new Error(`no label ${label}`);
  return scope.querySelector<T>(`#${CSS.escape(l.getAttribute('for')!)}`) ?? (document.getElementById(l.getAttribute('for')!) as T);
}
const pick = async (el: HTMLSelectElement | HTMLInputElement, v: string) => {
  el.value = v;
  el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true }));
  await settle();
};
async function click(el: HTMLElement): Promise<void> {
  el.click();
  await settle();
}
async function submit(form: HTMLFormElement | null): Promise<void> {
  form!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
  await settle();
}
const LOG4J = /^Assign CVE-2021-44228 in org\.apache\.logging\.log4j:log4j-core@2\.14\.1/;
const log4jRow = () => all('tbody tr').find((r) => r.textContent!.includes('CVE-2021-44228'))!;
const navLink = () => document.querySelector<HTMLAnchorElement>('.sidebar nav a[href="/assigned"]');

describe('Assign', () => {
  it('Manage offers only the decisions; a row is assigned to a team, then a person, then unassigned', async () => {
    const api = mock();
    await start(api, '/findings');
    await click(button(/^Manage CVE-2021-44228 in org\.apache\.logging\.log4j:log4j-core@2\.14\.1/));
    expect(all('.dialog input[type="radio"]').map((r) => (r as HTMLInputElement).value)).toEqual(['not-affected', 'snooze', 'accepted-risk']);
    await click(button('Cancel', document.querySelector('.dialog')!));

    await click(button(LOG4J));
    let dialog = document.querySelector('.dialog')!;
    expect(dialog.querySelector('h2')?.textContent).toBe('Assign');
    expect(all('.dialog [role="tab"]').map((t) => t.textContent)).toEqual(['Team', 'Person']);
    await submit(dialog.querySelector('form'));
    expect(text('.dialog [role="alert"]')).toContain('Choose a team.');
    await pick(labelled<HTMLSelectElement>('Team', dialog), 'web');
    await submit(dialog.querySelector('form'));
    expect(text('.toast')).toBe('Assigned 1 finding to Web.');
    expect(api.calls.some((c) => /^assign web \d+$/.test(c))).toBe(true);
    expect(log4jRow().querySelector('.assigned-cell')!.textContent).toBe('Web');

    await click(button(LOG4J));
    dialog = document.querySelector('.dialog')!;
    await click(button('Person', dialog));
    expect(all('.dialog [role="tab"][aria-selected="true"]').map((t) => t.textContent)).toEqual(['Person']);
    const person = labelled<HTMLSelectElement>('Person', dialog);
    expect([...person.options].map((o) => o.textContent)).toEqual(['Choose a person…', 'Kim', 'Sam', 'You (you)']);
    await pick(person, mockPersonRef('u-3'));
    await submit(dialog.querySelector('form'));
    expect(text('.toast')).toBe('Assigned 1 finding to Kim.');
    expect(log4jRow().querySelector('.assigned-cell')!.textContent).toBe('Kim');

    await click(button(LOG4J));
    await click(button('Unassign', document.querySelector('.dialog')!));
    expect(text('.toast')).toBe('Removed the assignment of 1 finding.');
    expect(log4jRow().querySelector('.assigned-cell')!.textContent).toBe('Nobody');
  });

  it('a selection is assigned from the bulk bar; the finding page has Assign too', async () => {
    const api = mock();
    await start(api, '/findings');
    const boxes = all('tbody input[type="checkbox"]') as HTMLInputElement[];
    for (const b of boxes.slice(0, 2)) {
      b.checked = true;
      b.dispatchEvent(new Event('change', { bubbles: true }));
    }
    await settle();
    await click(button('Assign…'));
    const dialog = document.querySelector('.dialog')!;
    await pick(labelled<HTMLSelectElement>('Team', dialog), 'platform');
    await submit(dialog.querySelector('form'));
    expect(text('.toast')).toBe('Assigned 2 findings to Platform.');
    expect(all('tbody .assigned-cell').filter((c) => c.textContent === 'Platform').length).toBe(2);

    await app!.navigate(log4jRow().querySelector<HTMLAnchorElement>('a[href^="/findings/"]')!.getAttribute('href')!);
    await settle();
    await click(button('Assign…'));
    const d2 = document.querySelector('.dialog')!;
    await click(button('Person', d2));
    await pick(labelled<HTMLSelectElement>('Person', d2), mockPersonRef('u-owner'));
    await submit(d2.querySelector('form'));
    expect(text('.facts')).toContain('Assigned toyou');
  });

  it('filters by "Assigned to": nobody, a team, a person, me and my teams', async () => {
    const api = mock();
    await start(api, '/findings');
    const total = all('tbody tr').length;
    await click(button(LOG4J));
    await pick(labelled<HTMLSelectElement>('Team', document.querySelector('.dialog')!), 'web');
    await submit(document.querySelector('.dialog form'));

    const filter = () => labelled<HTMLSelectElement>('Assigned to');
    expect([...filter().options].map((o) => o.textContent)).toEqual(expect.arrayContaining(['Anyone', 'Me and my teams', 'Me', 'Nobody', 'Web', 'Kim', 'Sam']));
    await pick(filter(), 'team:web');
    expect(all('tbody tr').map((r) => r.querySelector('.assigned-cell')!.textContent)).toEqual(['Web']);
    await pick(filter(), 'none');
    expect(all('tbody tr').length).toBe(total - 1);
    await pick(filter(), 'mine');
    expect(text()).not.toContain('CVE-2021-44228'); // not in Web yet
    await api.addTeamMember('web', mockPersonRef('u-owner'));
    await app!.navigate('/findings?assigned=mine');
    await settle();
    expect(all('tbody tr').map((r) => r.querySelector('.assigned-cell')!.textContent)).toEqual(['Web']);
  });
});

describe('Assigned to me', () => {
  it('counts new assignments to me or my teams on the menu entry; opening the view lists them and resets the count', async () => {
    const api = mock();
    await api.addTeamMember('platform', mockPersonRef('u-owner'));
    await start(api, '/');
    expect(navLink()?.textContent).toBe('Assigned to me');
    expect(navLink()!.querySelector('.nav-badge')).toBeNull();

    // Kim's finding goes to me, and Sam hands another to my team.
    const ids = (await api.listFindings({ limit: 100 })).items.map((f) => f.id);
    clock += 60_000;
    api.assignAs([ids[0]!], { userId: mockPersonRef('u-owner') }, 'u-3');
    api.assignAs([ids[1]!], { teamId: 'platform', userId: mockPersonRef('u-3') }, 'u-2');
    await app!.navigate('/repos');
    await settle();
    expect(navLink()!.querySelector('.nav-badge')!.textContent).toBe('2');
    expect(navLink()!.getAttribute('aria-label')).toBe('Assigned to me, 2 new');

    await app!.navigate('/assigned');
    await settle();
    expect(text('h1')).toBe('Assigned to me');
    expect(api.calls).toContain('markAssignmentsSeen');
    expect(navLink()!.querySelector('.nav-badge')).toBeNull();
    expect(all('tbody .assigned-cell').map((c) => c.textContent).sort()).toEqual(['Platform, Kim', 'you']);

    await app!.navigate('/');
    await settle();
    expect(navLink()!.querySelector('.nav-badge')).toBeNull();
    // My own assignments do not count.
    clock += 60_000;
    await api.assign([ids[2]!], { teamId: 'platform' });
    await app!.navigate('/repos');
    await settle();
    expect(navLink()!.querySelector('.nav-badge')).toBeNull();
  });
});

describe('People: teams', () => {
  const teamCard = (name: string) => all('.team-card').find((c) => c.querySelector('h3')?.textContent === name)!;

  it('Settings links to People; owners create, rename and delete teams and add and remove people', async () => {
    const api = mock();
    await start(api, '/settings');
    expect(document.querySelector('main a[href="/people"]')).toBeTruthy();
    await app!.navigate('/settings/people');
    await settle();
    expect(text('h1')).toBe('People');
    expect(text('#teams-title')).toBe('Teams');

    await submit(document.querySelector('.team-form'));
    expect(text('.teams-section')).toContain('Give the team a name.');
    await pick(document.querySelector<HTMLInputElement>('#team-name')!, 'Payments API');
    await submit(document.querySelector('.team-form'));
    expect(api.calls).toContain('createTeam payments-api');
    expect(teamCard('Payments API').textContent).toContain('Nobody in this team yet.');

    await pick(document.querySelector<HTMLSelectElement>('#add-person-payments-api')!, mockPersonRef('u-3'));
    await click(document.querySelector<HTMLButtonElement>('[data-add-person="payments-api"]')!);
    expect(text('.toast')).toBe('Added Kim to Payments API.');
    expect([...teamCard('Payments API').querySelectorAll('li')].map((l) => l.textContent!.replace(/\s*Remove$/, ''))).toEqual(['Kim']);
    expect(await api.listTeamMembers()).toMatchObject({ 'payments-api': [mockPersonRef('u-3')] });

    await click(button('Remove Kim from Payments API'));
    expect(await api.listTeamMembers()).toMatchObject({ 'payments-api': [] });

    await pick(document.querySelector<HTMLInputElement>('#rename-payments-api')!, 'Payments');
    await click(document.querySelector<HTMLButtonElement>('[data-rename="payments-api"]')!);
    expect(teamCard('Payments')).toBeTruthy();

    await click(document.querySelector<HTMLButtonElement>('[data-delete-team="payments-api"]')!);
    await click(button('Delete team', document.querySelector('.dialog')!));
    expect(api.calls).toContain('deleteTeam payments-api');
    expect(all('.team-card h3').map((h) => h.textContent)).not.toContain('Payments');
  });

  it('a member sees who is in which team but cannot change it', async () => {
    const api = mock({ role: 'member' });
    await api.addTeamMember('web', mockPersonRef('u-owner')).catch(() => undefined);
    await start(api, '/settings/people');
    expect(document.querySelector('.team-form')).toBeNull();
    expect(document.querySelector('[data-delete-team]')).toBeNull();
    expect(text('.teams-section')).toContain('Owners and admins create teams and choose who is in them.');
  });
});
