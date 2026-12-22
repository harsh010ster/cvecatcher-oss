/**
 * "Assign" is separate from the decision ("Manage"). Infosec often does not know whether a finding
 * affects a team; they hand it to the team (or one person), and that team decides. One dialog with two tabs, Team and
 * Person (the workspace's members), plus "Unassign". It serves a Findings row (all its files), a selection (bulk bar)
 * and the finding page. People are sent to the api by their personal ref id (Member.personRef), never by e-mail.
 */
import type { Team } from '@cvecatcher/contracts';
import type { Assignee, BulkResult, FindingItem, Member } from '../../api/types.js';
import { h, uid } from '../dom.js';
import { explainError, renderExplained } from '../errors.js';
import { countRows, plural } from '../model.js';
import { busy, field, modal, select, type AppContext } from '../ui.js';
import { renderFailures } from './triage.js';

/** Members that can be picked (they have a personal ref id), sorted by name. */
export function assignablePeople(members: readonly Member[]): { ref: string; name: string }[] {
  return members
    .filter((m): m is Member & { personRef: string } => typeof m.personRef === 'string' && m.personRef.length > 0)
    .map((m) => ({ ref: m.personRef, name: m.displayName || m.email || 'Member' }))
    .sort((a, b) => a.name.localeCompare(b.name) || (a.ref < b.ref ? -1 : 1));
}

/** "Platform" / "Kim" / "you" / "a former member": who a finding is assigned to, in words. */
export function assigneeLabel(a: Assignee | null | undefined, o: { teams: readonly Team[]; people: ReadonlyMap<string, string>; me?: string }): string | null {
  if (!a) return null;
  const parts: string[] = [];
  if (a.teamId) parts.push(o.teams.find((t) => t.id === a.teamId)?.name ?? a.teamId);
  if (a.userId) parts.push(a.userId === o.me ? 'you' : (o.people.get(a.userId) ?? 'a former member'));
  return parts.length ? parts.join(', ') : null;
}

/** "Assigned 3 findings to Platform." */
export function assignedSentence(n: number, to: string | null): string {
  const what = plural(n, 'finding', 'findings');
  return to ? `Assigned ${what} to ${to}.` : `Removed the assignment of ${what}.`;
}

export interface AssignDialogOptions {
  ctx: AppContext;
  findings: readonly FindingItem[];
  /** Other findings of the same row (finding page: the row's files). */
  alsoIds?: readonly string[];
  trigger?: HTMLElement | null;
  /** Workspace members; loaded by the dialog when absent. */
  members?: readonly Member[];
  onDone: (result: BulkResult) => void;
}

export function openAssignDialog(opts: AssignDialogOptions): void {
  const { ctx, findings } = opts;
  const ids = [...new Set([...findings.map((f) => f.id), ...(opts.alsoIds ?? [])])];
  const rows = countRows(findings);
  const single = rows === 1 ? findings[0]! : undefined;
  const current = single?.assignment ?? null;
  const subject = single ? `${single.advisoryId} in ${single.asset.name}@${single.asset.version}` : plural(rows, 'selected finding', 'selected findings');

  const errorBox = h('div', { class: 'error-slot' });
  const teams = [...ctx.teams].sort((a, b) => a.name.localeCompare(b.name));
  const teamSel = select('assign-team', [['', 'Choose a team…'], ...teams.map((t) => [t.id, t.name] as const)], current?.teamId ?? '');
  teamSel.id = uid('assign-team');
  const personSel = select('assign-person', [['', 'Loading the members…']]);
  personSel.id = uid('assign-person');
  personSel.disabled = true;
  const hosted = !!ctx.session.user;

  let tab: 'team' | 'person' = current?.userId && !current.teamId ? 'person' : 'team';
  const tabIds = { team: uid('tab-team'), person: uid('tab-person') };
  const panelIds = { team: uid('panel-team'), person: uid('panel-person') };
  const panels = {
    team: h('div', { id: panelIds.team, role: 'tabpanel', 'aria-labelledby': tabIds.team }, field('Team', teamSel, 'The team decides whether it is affected. Its members see it in "Assigned to me".')),
    person: h('div', { id: panelIds.person, role: 'tabpanel', 'aria-labelledby': tabIds.person }, field('Person', personSel, 'A member of this workspace. They see it in "Assigned to me".')),
  };
  const tabBtn = (k: 'team' | 'person', label: string) =>
    h('button', { type: 'button', role: 'tab', id: tabIds[k], class: 'tab', 'aria-controls': panelIds[k], 'data-tab': k, onclick: () => setTab(k) }, label);
  const tabButtons = { team: tabBtn('team', 'Team'), person: tabBtn('person', 'Person') };
  const tablist = h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Assign to' }, tabButtons.team, hosted ? tabButtons.person : null);
  tablist.addEventListener('keydown', (e) => {
    if (!hosted || (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft')) return;
    e.preventDefault();
    setTab(tab === 'team' ? 'person' : 'team');
    tabButtons[tab].focus();
  });
  const setTab = (k: 'team' | 'person') => {
    tab = k;
    for (const key of ['team', 'person'] as const) {
      const on = key === k;
      tabButtons[key].setAttribute('aria-selected', String(on));
      tabButtons[key].setAttribute('tabindex', on ? '0' : '-1');
      if (on) tabButtons[key].setAttribute('aria-current', 'page');
      else tabButtons[key].removeAttribute('aria-current');
      panels[key].hidden = !on;
    }
    errorBox.replaceChildren();
  };

  const people = (members: readonly Member[]) => {
    const list = assignablePeople(members);
    personSel.replaceChildren(...[['', list.length ? 'Choose a person…' : 'No members to choose'] as const, ...list.map((p) => [p.ref, p.ref === ctx.session.personRef ? `${p.name} (you)` : p.name] as const)].map(([v, t]) => h('option', { value: v }, t)));
    personSel.value = current?.userId && list.some((p) => p.ref === current.userId) ? current.userId : '';
    personSel.disabled = !list.length;
  };
  if (hosted) {
    if (opts.members) people(opts.members);
    else
      void ctx.api.listMembers(ctx.session.tenantId).then(
        (m) => people(m),
        () => {
          personSel.replaceChildren(h('option', { value: '' }, 'The members could not be loaded'));
        },
      );
  }

  const run = (to: Assignee | null, label: string | null, button: HTMLButtonElement) => {
    errorBox.replaceChildren();
    void busy(button, to ? 'Assigning…' : 'Removing…', () => ctx.api.assign(ids, to)).then(
      (r) => {
        if (r.succeeded) {
          const ok = new Set(r.results.filter((x) => x.ok).map((x) => x.id));
          ctx.announce(assignedSentence(countRows(findings.filter((f) => ok.has(f.id))) || 1, label));
          opts.onDone(r);
        }
        const failures = renderFailures(r);
        if (failures) errorBox.replaceChildren(failures);
        else m.close();
      },
      (err: unknown) => errorBox.replaceChildren(renderExplained(explainError(err))),
    );
  };

  const submit = h('button', { type: 'submit', class: 'button primary' }, 'Assign') as HTMLButtonElement;
  const unassign = current || !single ? (h('button', { type: 'button', class: 'button subtle', 'data-unassign': '' }, 'Unassign') as HTMLButtonElement) : null;
  unassign?.addEventListener('click', () => run(null, null, unassign));
  const form = h(
    'form',
    { class: 'assign-form', novalidate: true },
    h('p', { class: 'triage-subject' }, subject),
    h('p', { class: 'hint' }, 'Assigning does not decide anything: whoever it is assigned to checks it and marks it not affected, snoozes it or accepts the risk.'),
    tablist,
    panels.team,
    panels.person,
    errorBox,
    h('div', { class: 'form-actions' }, unassign, h('button', { type: 'button', class: 'button subtle', onclick: () => m.close() }, 'Cancel'), submit),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    if (tab === 'team') {
      if (!teamSel.value) return void errorBox.replaceChildren(renderExplained({ message: 'Choose a team.', next: 'Pick the team that should check this finding.' }));
      run({ teamId: teamSel.value }, teams.find((t) => t.id === teamSel.value)?.name ?? teamSel.value, submit);
      return;
    }
    if (!personSel.value) return void errorBox.replaceChildren(renderExplained({ message: 'Choose a person.', next: 'Pick the member who should check this finding.' }));
    const name = personSel.selectedOptions[0]?.textContent ?? 'them';
    run({ userId: personSel.value }, personSel.value === ctx.session.personRef ? 'you' : name, submit);
  });
  setTab(hosted ? tab : 'team');
  const m = modal('Assign', form, { returnFocus: opts.trigger ?? null });
}
