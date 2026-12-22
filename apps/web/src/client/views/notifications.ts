/**
 * /settings/notifications: per team, who gets email (the team's members or a list address), which Slack
 * channel, and from which priority up. Saved with PUT /v1/teams/:id (the whole team: the api replaces it).
 * The Slack field shows while the `slack` flag is on.
 */
import { PRIORITY_TIERS, type PriorityTier, type Team } from '../../api/types.js';
import { fill, h } from '../dom.js';
import { TIER_LABEL } from '../model.js';
import { busy, errorPage, errorSlot, field, loading, pageHeader, select, statusLine, type AppContext } from '../ui.js';

type EmailMode = 'off' | 'members' | 'list';

export function emailModeOf(t: Team): EmailMode {
  const e = t.channels.email;
  return !e ? 'off' : e === 'members' ? 'members' : 'list';
}

/** The team with the form's values; channels the form does not manage (jira, linear, ...) are kept. */
export function teamWithSettings(t: Team, s: { email: EmailMode; list: string; slack: string; threshold: PriorityTier }): Team {
  const channels = { ...t.channels };
  if (s.email === 'off') delete channels.email;
  else channels.email = s.email === 'members' ? 'members' : s.list.trim();
  const slack = s.slack.trim();
  if (slack) channels.slack = slack.startsWith('#') || slack.startsWith('@') ? slack : `#${slack}`;
  else delete channels.slack;
  return { ...t, channels, notifyThreshold: s.threshold };
}

export async function showNotifications(ctx: AppContext, el: HTMLElement): Promise<void> {
  fill(el, pageHeader('Notifications'), loading());
  let teams: Team[];
  try {
    teams = await ctx.api.listTeams();
  } catch (e) {
    if (ctx.alive()) fill(el, errorPage('Could not load notification settings', e));
    return;
  }
  if (!ctx.alive()) return;
  const slackShown = ctx.flags.slack;

  const teamForm = (t: Team) => {
    const idp = `team-${t.id}`;
    const mode = select('email', [['off', 'No email'], ['members', "The team's members"], ['list', 'A list address']], emailModeOf(t));
    mode.id = `${idp}-email`;
    const list = h('input', { type: 'email', id: `${idp}-list`, name: 'list', autocomplete: 'off', value: emailModeOf(t) === 'list' ? (t.channels.email ?? '') : '' }) as HTMLInputElement;
    const listField = field('List address', list, 'e.g. security@company.com');
    const slack = h('input', { type: 'text', id: `${idp}-slack`, name: 'slack', autocomplete: 'off', value: t.channels.slack ?? '', placeholder: '#team-security' }) as HTMLInputElement;
    const threshold = select('threshold', PRIORITY_TIERS.map((p) => [p, `${TIER_LABEL[p]} and above`] as const), t.notifyThreshold);
    threshold.id = `${idp}-threshold`;
    const errs = errorSlot();
    const status = statusLine();
    const save = h('button', { type: 'submit', class: 'button primary', disabled: !ctx.canManage }, 'Save');
    const syncList = () => (listField.hidden = mode.value !== 'list');
    mode.addEventListener('change', syncList);
    syncList();
    const form = h(
      'form',
      { class: 'team-settings', novalidate: true, 'aria-labelledby': `${idp}-title` },
      h('h2', { id: `${idp}-title` }, t.name),
      field('Email', mode),
      listField,
      slackShown
        ? field('Slack channel', slack, 'Messages go to this channel; critical and known-exploited findings also mention the on-call group.')
        : null,
      field('Notify about', threshold),
      errs.el,
      status.el,
      save,
    );
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      errs.clear();
      status.clear();
      if (mode.value === 'list' && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(list.value.trim())) {
        errs.el.replaceChildren(h('div', { class: 'alert error', role: 'alert' }, h('p', null, 'That is not an email address.'), h('p', { class: 'alert-next' }, 'Enter the list address, e.g. security@company.com, or pick another email option.')));
        list.focus();
        return;
      }
      const next = teamWithSettings(t, { email: mode.value as EmailMode, list: list.value, slack: slackShown ? slack.value : (t.channels.slack ?? ''), threshold: threshold.value as PriorityTier });
      void busy(save, 'Saving…', () => ctx.api.updateTeam(next)).then(
        (saved) => {
          teams = teams.map((x) => (x.id === saved.id ? saved : x));
          t = saved;
          status.set(`Saved. ${t.name} is notified about ${TIER_LABEL[saved.notifyThreshold].toLowerCase()} findings and above.`);
        },
        (err: unknown) => errs.show(err),
      );
    });
    return form;
  };

  fill(
    el,
    pageHeader('Notifications', 'Findings are routed to teams. Choose how each team hears about new ones.'),
    ctx.canManage ? null : h('p', { class: 'note' }, 'Only owners and admins change these settings.'),
    teams.length ? h('div', { class: 'team-grid' }, [...teams].sort((a, b) => (a.name < b.name ? -1 : 1)).map(teamForm)) : h('p', null, 'No teams yet. Teams come from CODEOWNERS, your Backstage catalog or ownership.yaml after the first scan. Repositories on a personal GitHub account have no teams: their findings go to the default team.'),
  );
}
