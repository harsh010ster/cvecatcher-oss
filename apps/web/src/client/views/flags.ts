/**
 * /admin/flags (WP-105, platform operators only): every feature flag with its default, global value and the
 * workspaces that override it. Operators switch a flag for everyone, or for one beta workspace, without a deploy.
 * The api enforces platform-admin; the app shows the page (and its nav link) only to platform-admin sessions.
 */
import { FEATURE_FLAG_KEYS, type FeatureFlagKey, type FlagAdmin, type FlagAdminRow } from '../../api/types.js';
import { fill, h } from '../dom.js';
import { FLAG_LABEL } from '../flags.js';
import { busy, errorPage, errorSlot, field, loading, pageHeader, select, type AppContext } from '../ui.js';

const onOff = (v: boolean) => (v ? 'On' : 'Off');

export async function showFlagAdmin(ctx: AppContext, el: HTMLElement): Promise<void> {
  const title = 'Feature flags';
  fill(el, pageHeader(title), loading());
  let data: FlagAdmin;
  try {
    data = await ctx.api.getFlagAdmin();
  } catch (e) {
    if (ctx.alive()) fill(el, errorPage('Could not load the feature flags', e));
    return;
  }
  if (!ctx.alive()) return;
  const errors = errorSlot();

  const reload = async () => {
    try {
      data = await ctx.api.getFlagAdmin();
    } catch (e) {
      errors.show(e);
    }
    draw();
  };

  const row = (r: FlagAdminRow): HTMLElement => {
    const toggle = h('button', { type: 'button', class: 'button small', 'data-flag': r.flag }, r.effective ? 'Turn off for everyone' : 'Turn on for everyone');
    toggle.addEventListener('click', () => {
      errors.clear();
      void busy(toggle, 'Saving…', () => ctx.api.setGlobalFlags({ [r.flag]: !r.effective })).then(
        async () => {
          ctx.announce(`${FLAG_LABEL[r.flag]}: ${onOff(!r.effective).toLowerCase()} for everyone.`);
          await reload();
        },
        (e: unknown) => errors.show(e),
      );
    });
    return h(
      'tr',
      { 'data-flag-row': r.flag },
      h('th', { scope: 'row' }, h('span', { class: 'mono' }, r.flag), h('br'), h('span', { class: 'muted' }, FLAG_LABEL[r.flag])),
      h('td', null, onOff(r.default)),
      h('td', null, r.global === null ? 'Not set' : onOff(r.global)),
      h('td', { 'data-effective': String(r.effective) }, h('strong', null, onOff(r.effective))),
      h('td', null, r.overrides.length ? h('ul', { class: 'plain' }, r.overrides.map((o) => h('li', null, h('span', { class: 'mono' }, o.tenantId), `: ${onOff(o.enabled).toLowerCase()}`))) : h('span', { class: 'muted' }, 'None')),
      h('td', null, toggle),
    );
  };

  const workspaceForm = (): HTMLElement => {
    const flag = select('flag', FEATURE_FLAG_KEYS.map((f) => [f, `${f}: ${FLAG_LABEL[f]}`] as const));
    const tenant = h('input', { type: 'text', name: 'tenant-id', required: true, maxlength: 128, autocomplete: 'off', spellcheck: 'false', placeholder: 't-…' }) as HTMLInputElement;
    const value = select('enabled', [['on', 'On for this workspace'], ['off', 'Off for this workspace'], ['clear', 'Clear (follow the global value)']]);
    const submit = h('button', { type: 'submit', class: 'button primary' }, 'Save override');
    const form = h(
      'form',
      { class: 'flag-override', novalidate: true },
      field('Flag', flag),
      field('Workspace id', tenant, 'Beta testers: switch a paid feature on for one workspace only.'),
      field('Value', value),
      h('div', { class: 'form-actions' }, submit),
    );
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      errors.clear();
      const t = tenant.value.trim();
      if (!t) return void tenant.focus();
      const enabled = value.value === 'clear' ? null : value.value === 'on';
      void busy(submit, 'Saving…', () => ctx.api.setWorkspaceFlag(flag.value as FeatureFlagKey, t, enabled)).then(
        async () => {
          ctx.announce(`${FLAG_LABEL[flag.value as FeatureFlagKey]}: override ${enabled === null ? 'cleared' : onOff(enabled).toLowerCase()} for ${t}.`);
          await reload();
        },
        (err: unknown) => errors.show(err),
      );
    });
    return form;
  };

  const draw = () => {
    fill(
      el,
      pageHeader(title, 'A workspace override beats the global value, which beats the default. Changes apply within seconds and are audited.'),
      errors.el,
      h(
        'section',
        { 'aria-labelledby': 'flags-table-title' },
        h('h2', { id: 'flags-table-title' }, 'All flags'),
        h(
          'div',
          { class: 'table-scroll', role: 'region', 'aria-labelledby': 'flags-table-title', tabindex: '0' },
          h(
            'table',
            { class: 'flags-table' },
            h('thead', null, h('tr', null, ['Flag', 'Default', 'Global', 'Effective', 'Workspace overrides', 'Change'].map((c) => h('th', { scope: 'col' }, c)))),
            h('tbody', null, data.flags.map(row)),
          ),
        ),
      ),
      h('section', { 'aria-labelledby': 'flags-override-title' }, h('h2', { id: 'flags-override-title' }, 'One workspace'), workspaceForm()),
      data.changes.length
        ? h(
            'section',
            { 'aria-labelledby': 'flags-history-title' },
            h('h2', { id: 'flags-history-title' }, 'Recent changes'),
            h('ul', { class: 'plain flag-history' }, data.changes.map((c) => h('li', null, `${c.at.slice(0, 16).replace('T', ' ')} · `, h('span', { class: 'mono' }, c.flag), ` ${c.tenantId ? `(${c.tenantId})` : '(everyone)'}: ${c.from === null ? 'unset' : onOff(c.from).toLowerCase()} → ${c.to === null ? 'cleared' : onOff(c.to).toLowerCase()}`))),
          )
        : null,
    );
  };
  draw();
}
