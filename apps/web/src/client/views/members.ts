/**
 * /settings/people (also /members, /settings/members): who is in the workspace and with which role; owners and admins
 * change roles, remove people and invite by email (the invite link is shown once to copy, and emailed when the server
 * has a mailer). Only owners grant or take away the owner role (the api enforces it; the UI does not offer it to admins).
 *
 * Teams on the same page. Owners and admins create, rename and delete teams and add or remove
 * people; everyone sees who is in which team. A member sees the findings of their teams and what is assigned to them.
 */
import type { Team } from '@cvecatcher/contracts';
import { WORKSPACE_ROLES, type Invite, type Member, type WorkspaceRole } from '../../api/types.js';
import { assignablePeople } from '../components/assign.js';
import { fill, h } from '../dom.js';
import { renderExplained } from '../errors.js';
import { ROLE_HINT, ROLE_LABEL, formatDate, plural } from '../model.js';
import { busy, confirmAction, copyButton, errorPage, errorSlot, field, loading, pageHeader, select, type AppContext } from '../ui.js';

const roleOptions = (ctx: AppContext) => WORKSPACE_ROLES.filter((r) => r !== 'owner' || ctx.isOwner).map((r) => [r, ROLE_LABEL[r]] as const);
const initial = (name: string) => (name.trim()[0] ?? '?').toUpperCase();

/** What each role may do, once under the list (the role pickers show the short names). */
const roleLegend = () =>
  h('dl', { class: 'role-legend' }, WORKSPACE_ROLES.map((r) => h('div', null, h('dt', null, ROLE_LABEL[r]), h('dd', null, ROLE_HINT[r]))));

/** A team id from its name: "Payments API" -> "payments-api" (made unique against `taken`). */
export function teamIdFor(name: string, taken: readonly string[]): string {
  const base = name.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 56) || 'team';
  let id = base;
  for (let i = 2; taken.includes(id); i++) id = `${base}-${i}`;
  return id;
}

export async function showMembers(ctx: AppContext, el: HTMLElement): Promise<void> {
  const tenantId = ctx.session.tenantId;
  fill(el, pageHeader('People'), loading());
  if (!ctx.session.user) {
    fill(el, pageHeader('People'), renderExplained({ message: 'Members are managed in the hosted workspace.', next: 'This server signs people in through your identity provider; manage access there.' }));
    return;
  }
  let members: Member[];
  let invites: Invite[] = [];
  let teamMembers: Record<string, string[]> | null = null;
  try {
    [members, invites, teamMembers] = await Promise.all([
      ctx.api.listMembers(tenantId),
      ctx.canManage ? ctx.api.listInvites(tenantId) : Promise.resolve([] as Invite[]),
      ctx.api.listTeamMembers().catch(() => null),
    ]);
  } catch (e) {
    if (ctx.alive()) fill(el, errorPage('Could not load the members', e));
    return;
  }
  if (!ctx.alive()) return;
  const me = ctx.session.user.id;
  const errors = errorSlot();
  const inviteResult = h('div', { 'aria-live': 'polite' });

  const reload = async () => {
    try {
      [members, invites, teamMembers] = await Promise.all([
        ctx.api.listMembers(tenantId),
        ctx.canManage ? ctx.api.listInvites(tenantId) : Promise.resolve([] as Invite[]),
        ctx.api.listTeamMembers().catch(() => null),
      ]);
      const fresh = await ctx.api.listTeams();
      ctx.teams.splice(0, ctx.teams.length, ...fresh);
    } catch (e) {
      errors.show(e);
    }
    if (ctx.alive()) draw();
  };
  const teamErrors = errorSlot();
  /** Teams the user has opened stay open when an add, remove or rename redraws the page. */
  const openTeams = new Set<string>();
  /** Runs a team change, then reloads the page's data; failures show above the teams. */
  const teamChange = (button: HTMLButtonElement, label: string, fn: () => Promise<unknown>, done: string) => {
    teamErrors.clear();
    void busy(button, label, fn).then(
      async () => {
        ctx.announce(done);
        await reload();
      },
      (e: unknown) => teamErrors.show(e),
    );
  };

  const teamCard = (t: Team) => {
    const people = assignablePeople(members);
    const names = new Map(people.map((p) => [p.ref, p.name]));
    const inTeam = teamMembers?.[t.id] ?? [];
    const headingId = `team-${t.id}`;
    const rows = inTeam.map((ref) => {
      const name = names.get(ref) ?? 'A former member';
      const remove = ctx.canManage ? (h('button', { type: 'button', class: 'button subtle small', 'aria-label': `Remove ${name} from ${t.name}` }, 'Remove') as HTMLButtonElement) : null;
      const face = h('span', { class: 'face', 'aria-hidden': 'true', 'data-initial': initial(name) });
      remove?.addEventListener('click', () => teamChange(remove, 'Removing…', () => ctx.api.removeTeamMember(t.id, ref), `Removed ${name} from ${t.name}.`));
      return h('li', { 'data-person': ref }, face, h('span', { class: 'grow' }, name, ref === ctx.session.personRef ? h('span', { class: 'muted' }, ' (you)') : null), remove);
    });
    let manage: HTMLElement | null = null;
    if (ctx.canManage) {
      const candidates = people.filter((p) => !inTeam.includes(p.ref));
      const pick = select(`add-${t.id}`, [['', candidates.length ? 'Choose a person…' : 'Everyone is in this team'], ...candidates.map((p) => [p.ref, p.name] as const)]);
      pick.id = `add-person-${t.id}`;
      pick.disabled = !candidates.length;
      const add = h('button', { type: 'button', class: 'button small', 'data-add-person': t.id }, 'Add') as HTMLButtonElement;
      add.addEventListener('click', () => {
        if (!pick.value) return void teamErrors.el.replaceChildren(renderExplained({ message: 'Choose a person.', next: 'Pick a member to add to the team.' }));
        const who = names.get(pick.value) ?? 'them';
        teamChange(add, 'Adding…', () => ctx.api.addTeamMember(t.id, pick.value), `Added ${who} to ${t.name}.`);
      });
      const rename = h('input', { type: 'text', name: `rename-${t.id}`, id: `rename-${t.id}`, value: t.name, maxlength: 200 }) as HTMLInputElement;
      const save = h('button', { type: 'button', class: 'button small subtle', 'data-rename': t.id }, 'Rename') as HTMLButtonElement;
      save.addEventListener('click', () => {
        const name = rename.value.trim();
        if (!name || name === t.name) return;
        teamChange(save, 'Saving…', () => ctx.api.updateTeam({ ...t, name }), `Renamed ${t.name} to ${name}.`);
      });
      const del = h('button', { type: 'button', class: 'button subtle small', 'data-delete-team': t.id }, 'Delete team') as HTMLButtonElement;
      del.addEventListener('click', () => {
        void confirmAction({
          title: `Delete ${t.name}?`,
          text: 'Its people are taken out of it. Findings it owns keep their team until the next scan routes them again; findings assigned to it stay assigned until someone reassigns them.',
          confirm: 'Delete team',
          returnFocus: del,
        }).then((yes) => {
          if (yes) teamChange(del, 'Deleting…', () => ctx.api.deleteTeam(t.id), `Deleted ${t.name}.`);
        });
      });
      manage = h(
        'div',
        { class: 'team-manage' },
        teamMembers ? h('div', { class: 'row-form' }, field('Add a person', pick), add) : null,
        h('div', { class: 'row-form' }, field('Team name', rename), save),
        h('div', { class: 'team-danger' }, del),
      );
    }
    const count = teamMembers ? plural(inTeam.length, 'person', 'people') : '';
    const faces = inTeam.slice(0, 4).map((ref) => h('span', { class: 'face', 'aria-hidden': 'true', 'data-initial': initial(names.get(ref) ?? '?') }));
    const card = h(
      'details',
      { class: 'team-card', 'aria-labelledby': headingId, 'data-team-id': t.id },
      h('summary', null, h('h3', { id: headingId }, t.name), h('span', { class: 'team-count muted' }, count), h('span', { class: 'faces' }, faces)),
      h(
        'div',
        { class: 'team-body' },
        teamMembers ? (rows.length ? h('ul', { class: 'team-people' }, rows) : h('p', { class: 'muted' }, 'Nobody in this team yet.')) : null,
        manage,
      ),
    ) as HTMLDetailsElement;
    card.open = openTeams.has(t.id);
    card.addEventListener('toggle', () => (card.open ? openTeams.add(t.id) : openTeams.delete(t.id)));
    return card;
  };

  const createTeamForm = () => {
    const name = h('input', { type: 'text', name: 'team-name', id: 'team-name', required: true, maxlength: 200, autocomplete: 'off' }) as HTMLInputElement;
    const submit = h('button', { type: 'submit', class: 'button primary' }, 'Create team') as HTMLButtonElement;
    name.placeholder = 'For example Payments, Platform or IT';
    const form = h('form', { class: 'team-form row-form', novalidate: true }, field('New team', name), submit);
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const n = name.value.trim();
      if (!n) {
        teamErrors.el.replaceChildren(renderExplained({ message: 'Give the team a name.', next: 'Type the name people know it by.' }));
        name.focus();
        return;
      }
      const id = teamIdFor(n, ctx.teams.map((t) => t.id));
      teamChange(submit, 'Creating…', () => ctx.api.createTeam(id, n), `Created the team ${n}.`);
    });
    return form;
  };

  const teamsSection = () =>
    h(
      'section',
      { 'aria-labelledby': 'teams-title', class: 'teams-section people-card' },
      h(
        'header',
        { class: 'people-card-head' },
        h('div', null, h('h2', { id: 'teams-title' }, 'Teams'), h('p', { class: 'muted' }, "Assign findings to a team. People with the Member role see only their teams' findings and what is assigned to them.")),
      ),
      teamErrors.el,
      teamMembers === null && ctx.teams.length ? h('p', { class: 'muted pad' }, 'This server does not keep who is in which team.') : null,
      ctx.teams.length ? h('div', { class: 'team-list' }, [...ctx.teams].sort((a, b) => a.name.localeCompare(b.name)).map(teamCard)) : h('p', { class: 'muted pad' }, 'No teams yet.'),
      ctx.canManage ? h('div', { class: 'people-card-foot' }, createTeamForm()) : h('p', { class: 'muted pad' }, 'Owners and admins create teams and choose who is in them.'),
    );

  const memberRow = (m: Member) => {
    const self = m.userId === me;
    const name = m.displayName ?? 'Member';
    const canEdit = ctx.canManage && !self && (ctx.isOwner || m.role !== 'owner');
    let roleCell: HTMLElement | string = ROLE_LABEL[m.role];
    if (canEdit) {
      const sel = select('role', roleOptions(ctx), m.role);
      sel.id = `role-${m.userId}`;
      sel.setAttribute('aria-label', `Role of ${name}`);
      sel.addEventListener('change', () => {
        const role = sel.value as WorkspaceRole;
        errors.clear();
        ctx.api.setMemberRole(tenantId, m.userId, role).then(
          () => {
            m.role = role;
            ctx.announce(`${name} is now ${ROLE_LABEL[role].toLowerCase()}. They are signed out of this workspace and get the new role at their next sign-in.`);
          },
          (e: unknown) => {
            sel.value = m.role;
            errors.show(e);
          },
        );
      });
      roleCell = sel;
    }
    const remove =
      canEdit || self
        ? h('button', { type: 'button', class: 'button subtle small', 'aria-label': self ? 'Leave this workspace' : `Remove ${name}` }, self ? 'Leave' : 'Remove')
        : null;
    remove?.addEventListener('click', () => {
      void confirmAction({
        title: self ? 'Leave this workspace?' : `Remove ${name}?`,
        text: self ? 'You lose access until someone invites you again.' : 'They lose access to this workspace at once.',
        confirm: self ? 'Leave' : 'Remove',
        returnFocus: remove,
      }).then(async (yes) => {
        if (!yes) return;
        errors.clear();
        try {
          await ctx.api.removeMember(tenantId, m.userId);
          if (self) {
            const other = ctx.session.workspaces.find((w) => w.tenantId !== tenantId);
            if (other) await ctx.api.switchWorkspace(other.tenantId);
            await ctx.restart(other ? '/' : '/sign-in');
            return;
          }
          ctx.announce(`Removed ${name}.`);
          await reload();
        } catch (e) {
          errors.show(e);
        }
      });
    });
    return h(
      'tr',
      { 'data-user-id': m.userId },
      h('th', { scope: 'row', 'data-initial': initial(name) }, name, self ? h('span', { class: 'muted' }, ' (you)') : null),
      h('td', null, m.email ?? h('span', { class: 'muted' }, 'hidden')),
      h('td', null, roleCell),
      h('td', { class: 'muted' }, formatDate(m.joinedAt)),
      h('td', null, remove),
    );
  };

  const inviteForm = () => {
    const email = h('input', { type: 'email', name: 'invite-email', id: 'invite-email', required: true, autocomplete: 'off', placeholder: 'name@company.com' }) as HTMLInputElement;
    const role = select('invite-role', roleOptions(ctx), 'member');
    role.id = 'invite-role';
    const errs = errorSlot();
    const submit = h('button', { type: 'submit', class: 'button primary' }, 'Send invite');
    const form = h('form', { class: 'invite-form row-form', novalidate: true }, field('Email address', email), field('Role', role), submit, errs.el);
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      errs.clear();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.value.trim())) {
        errs.el.replaceChildren(renderExplained({ message: 'That is not an email address.', next: 'Enter the work address of the person you invite.' }));
        email.focus();
        return;
      }
      void busy(submit, 'Inviting…', () => ctx.api.createInvite(tenantId, email.value.trim(), role.value as WorkspaceRole)).then(
        (r) => {
          const url = new URL(r.inviteUrl, window.location.origin).href;
          const box = h('input', { type: 'text', readonly: true, value: url, class: 'mono', id: 'invite-link' }) as HTMLInputElement;
          inviteResult.replaceChildren(
            h(
              'div',
              { class: 'alert success' },
              h('p', null, r.emailed ? `Invite sent to ${r.invite.email ?? 'them'}.` : `Invite created for ${r.invite.email ?? 'them'}; email is not set up on this server, so send them the link yourself.`),
              field('Invite link (works once, until ' + formatDate(r.invite.expiresAt) + ')', box),
              copyButton(() => url, 'Copy link'),
            ),
          );
          email.value = '';
          void reload();
        },
        (err: unknown) => errs.show(err),
      );
    });
    return form;
  };

  const inviteRow = (i: Invite) =>
    h(
      'tr',
      { class: 'invite-row' },
      h('th', { scope: 'row', 'data-initial': initial(i.email ?? '?') }, h('span', { class: 'pill' }, 'Invited')),
      h('td', null, i.email ?? 'Link invite'),
      h('td', null, ROLE_LABEL[i.role]),
      h('td', { class: 'muted' }, `Until ${formatDate(i.expiresAt)}`),
      h('td', null),
    );

  /**
   * ("haphazard, not in steps"; like Linear's members settings): two cards. Members: invite row on
   * top, then one list of people and pending invites, roles explained once below. Teams: one row per team that opens
   * to manage it.
   */
  const draw = () => {
    const pending = invites.length ? `, ${plural(invites.length, 'pending invite', 'pending invites')}` : '';
    fill(
      el,
      pageHeader('People', `${plural(members.length, 'member', 'members')}${pending}`),
      errors.el,
      h(
        'section',
        { class: 'people-card', 'aria-labelledby': 'members-title' },
        h(
          'header',
          { class: 'people-card-head' },
          h('div', null, h('h2', { id: 'members-title' }, 'Members'), h('p', { class: 'muted' }, 'Everyone with access to this workspace.')),
        ),
        ctx.canManage
          ? h('div', { class: 'people-invite', 'aria-labelledby': 'invite-title' }, h('h3', { id: 'invite-title', class: 'visually-hidden' }, 'Invite someone'), inviteForm(), inviteResult)
          : null,
        h(
          'div',
          { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'Members' },
          h(
            'table',
            { class: 'people-table' },
            h('caption', { class: 'visually-hidden' }, 'Members and their roles'),
            h('thead', null, h('tr', null, ['Name', 'Email', 'Role', 'Joined'].map((c) => h('th', { scope: 'col' }, c)), h('th', { scope: 'col' }, h('span', { class: 'visually-hidden' }, 'Actions')))),
            h('tbody', { 'data-members': '' }, members.map(memberRow)),
            invites.length ? h('tbody', { 'data-invites': '' }, invites.map(inviteRow)) : null,
          ),
        ),
        h('footer', { class: 'people-card-foot' }, roleLegend(), ctx.canManage ? null : h('p', { class: 'muted' }, 'Owners and admins invite people and change roles.')),
      ),
      teamsSection(),
    );
  };
  draw();
}
