/**
 * WP-140 `/repos` (Repositories): every repository the workspace watches, in plain words: its name, when it was last
 * checked (or that its first scan is running), a link to its report, "Details" and "Remove". Scans that are running
 * show as progress cards with real numbers (components/scanWatch.ts). The environment column and the "Include test
 * fixtures" checkbox moved to the per-repository details view (`/repos/:id/settings`).
 */
import { ENVIRONMENTS, type Coverage, type Environment, type Repo } from '../../api/types.js';
import { fill, h } from '../dom.js';
import { renderError } from '../errors.js';
import { formatDate, plural, PROVIDER_LABEL } from '../model.js';
import { busy, confirmAction, errorPage, errorSlot, field, loading, pageHeader, select, statusLine, type AppContext } from '../ui.js';
import { scanWatch } from '../components/scanWatch.js';
import { ADD_REPO_PATH } from './addRepo.js';
import { repoReportPath } from './repoReport.js';

export const repoSettingsPath = (id: string): string => `/repos/${encodeURIComponent(id)}/settings`;

/** Status of one repo in plain words. */
export function repoStatus(r: Repo, cov: Coverage | undefined): { text: string; kind: 'ok' | 'pending' | 'warn' } {
  const t = cov?.targets.find((x) => x.targetId === r.id);
  if (t) return { text: `Checked ${formatDate(t.recordedAt)}`, kind: 'ok' };
  return { text: cov ? 'First scan running' : 'Unknown', kind: 'pending' };
}

async function loadAll(ctx: AppContext): Promise<Repo[]> {
  const all: Repo[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < 20; i++) {
    const page = await ctx.api.listRepos(cursor);
    all.push(...page.items);
    if (!page.nextCursor) break;
    cursor = page.nextCursor;
  }
  return all;
}

export async function showRepos(ctx: AppContext, el: HTMLElement): Promise<void> {
  fill(el, pageHeader('Repositories'), loading());
  let repos: Repo[];
  let coverage: Coverage | undefined;
  try {
    repos = await loadAll(ctx);
    coverage = await ctx.api.getCoverage().catch(() => undefined);
  } catch (e) {
    if (ctx.alive()) fill(el, pageHeader('Repositories'), errorPage('Could not load your repositories', e));
    return;
  }
  if (!ctx.alive()) return;
  const errors = errorSlot();
  // Repositories without a finished scan get a progress card (it polls until each one's report is written).
  const watch = scanWatch(ctx, {
    onFinished: () => {
      void ctx.api.getCoverage().then((c) => {
        coverage = c;
        if (ctx.alive()) drawTable();
      }, () => undefined);
    },
  });
  const running = repos.filter((r) => coverage !== undefined && !coverage.targets.some((t) => t.targetId === r.id));
  const progress = h('section', { class: 'scan-progress', 'aria-labelledby': 'scan-progress-title', hidden: !running.length }, h('h2', { id: 'scan-progress-title' }, 'Scans'), watch.el);
  const tableSlot = h('div');

  const drawTable = () => {
    const rows = [...repos].sort((a, b) => (a.ref.toLowerCase() < b.ref.toLowerCase() ? -1 : 1));
    fill(
      tableSlot,
      rows.length
        ? h(
            'ul',
            { class: 'repo-rows', 'aria-label': 'Repositories' },
            rows.map((r) => {
              const st = repoStatus(r, coverage);
              const checked = coverage?.targets.some((x) => x.targetId === r.id);
              const remove = h('button', { type: 'button', class: 'button subtle small', 'aria-label': `Remove ${r.ref}` }, 'Remove');
              remove.addEventListener('click', () => {
                void confirmAction({
                  title: `Remove ${r.ref}?`,
                  text: 'We stop checking it. Its report stays for your records.',
                  confirm: 'Remove',
                  returnFocus: remove,
                }).then(async (yes) => {
                  if (!yes) return;
                  errors.clear();
                  try {
                    await ctx.api.removeRepo(r.id);
                    repos = repos.filter((x) => x.id !== r.id);
                    ctx.announce(`Removed ${r.ref}.`);
                    drawTable();
                    el.querySelector<HTMLElement>('h1')?.focus();
                  } catch (e) {
                    errors.show(e);
                  }
                });
              });
              return h(
                'li',
                { class: 'repo-row', 'data-repo-id': r.id },
                h('div', { class: 'repo-row-main' }, h('span', { class: 'repo-name' }, r.ref), h('span', { class: `pill ${st.kind}` }, st.text)),
                h(
                  'div',
                  { class: 'repo-row-actions' },
                  checked ? h('a', { class: 'button small', href: repoReportPath(r.id), 'aria-label': `Report for ${r.ref}` }, 'Report') : null,
                  h('a', { class: 'button subtle small', href: repoSettingsPath(r.id), 'aria-label': `Details of ${r.ref}` }, 'Details'),
                  ctx.canAct ? remove : null,
                ),
              );
            }),
          )
        : h(
            'div',
            { class: 'empty-state' },
            h('h2', null, 'No repositories yet'),
            h('p', null, 'Add one and we check it every day for known security problems.'),
            ctx.canManage ? h('p', null, h('a', { class: 'button primary big', href: ADD_REPO_PATH }, 'Add repositories')) : h('p', { class: 'muted' }, 'Ask a workspace owner or admin to add them.'),
          ),
    );
  };

  fill(
    el,
    pageHeader('Repositories', repos.length ? 'We check these every day for known security problems.' : undefined, repos.length && ctx.canManage ? h('a', { class: 'button primary', href: ADD_REPO_PATH }, 'Add repositories') : null),
    errors.el,
    progress,
    tableSlot,
  );
  drawTable();
  watch.watch(running.map((r) => ({ id: r.id, name: r.ref, reportHref: repoReportPath(r.id) })));
}

const ENV_LABEL: Record<Environment, string> = { prod: 'Production', staging: 'Staging', dev: 'Development' };

/**
 * WP-140 `/repos/:id/settings`: where the per-repository scan settings live now (environment, reachable from the
 * internet, include test fixtures), plus "Scan again".
 */
export async function showRepoSettings(ctx: AppContext, el: HTMLElement, id: string): Promise<void> {
  fill(el, pageHeader('Repository details'), loading());
  let repo: Repo | undefined;
  try {
    repo = (await loadAll(ctx)).find((r) => r.id === id);
  } catch (e) {
    if (ctx.alive()) fill(el, pageHeader('Repository details'), errorPage('Could not load this repository', e));
    return;
  }
  if (!ctx.alive()) return;
  if (!repo) {
    fill(el, pageHeader('Repository details'), h('p', null, 'This repository is not in this workspace. ', h('a', { href: '/repos' }, 'See all repositories')));
    return;
  }
  const r = repo;
  const env = select('environment', ENVIRONMENTS.map((e) => [e, ENV_LABEL[e]] as const), r.environment);
  env.id = 'repo-environment';
  const internet = h('input', { type: 'checkbox', id: 'repo-internet', checked: r.internetFacing }) as HTMLInputElement;
  const fixtures = h('input', { type: 'checkbox', id: 'repo-fixtures', checked: r.includeTestFixtures === true, 'data-fixtures-toggle': r.id }) as HTMLInputElement;
  const errs = errorSlot();
  const status = statusLine();
  const save = h('button', { type: 'submit', class: 'button primary', disabled: !ctx.canAct }, 'Save');
  const form = h(
    'form',
    { class: 'repo-settings', novalidate: true },
    field('Environment', env, 'Production problems are ranked first.'),
    h('div', { class: 'choice' }, internet, h('label', { for: 'repo-internet' }, 'Reachable from the internet')),
    r.includeTestFixtures !== undefined
      ? h(
          'div',
          { class: 'choice' },
          fixtures,
          h('label', { for: 'repo-fixtures' }, 'Include test fixtures', h('span', { class: 'hint' }, ' Also read dependency files in test folders (fixtures/, testdata/, golden/, snapshots). Off by default.')),
        )
      : null,
    r.skippedTestFixtures ? h('p', { class: 'muted small' }, `The last scan skipped ${plural(r.skippedTestFixtures, 'test-fixture file', 'test-fixture files')}.`) : null,
    errs.el,
    status.el,
    h('div', { class: 'form-actions start' }, save),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    errs.clear();
    status.clear();
    const patch = {
      environment: env.value as Environment,
      internetFacing: internet.checked,
      ...(r.includeTestFixtures !== undefined ? { includeTestFixtures: fixtures.checked } : {}),
    };
    void busy(save, 'Saving…', () => ctx.api.updateRepo(r.id, patch)).then(
      () => status.set('Saved. It applies from the next scan on.'),
      (err: unknown) => errs.show(err),
    );
  });
  const scanErr = h('div');
  const again = h('button', { type: 'button', class: 'button' }, 'Scan again now');
  again.addEventListener('click', () =>
    void busy(again, 'Starting…', () => ctx.api.rescanRepo(r.id)).then(
      () => {
        ctx.announce(`A new scan of ${r.ref} started.`);
        ctx.navigate('/repos');
      },
      (e: unknown) => fill(scanErr, renderError(e)),
    ),
  );
  fill(
    el,
    pageHeader(r.ref, `${r.kind === 'upload' ? 'Uploaded files' : PROVIDER_LABEL[r.provider]}${r.private === false ? ', public' : r.private ? ', private' : ''}.`, h('a', { class: 'button subtle', href: '/repos' }, 'All repositories')),
    h('section', { class: 'settings-section', 'aria-labelledby': 'scan-settings-title' }, h('h2', { id: 'scan-settings-title' }, 'How we scan it'), form),
    ctx.canAct ? h('section', { class: 'settings-section', 'aria-labelledby': 'scan-now-title' }, h('h2', { id: 'scan-now-title' }, 'Scan now'), h('p', null, 'We check it every day. You can also start a scan now.'), again, scanErr) : null,
  );
}
