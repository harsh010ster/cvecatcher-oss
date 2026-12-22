/**
 * WP-140 `/repos/add`: the one screen to add repositories (replaces the 3-step onboarding wizard and the scattered
 * add-repo entry points; /onboarding, /add-repo and the old connect links redirect here).
 *
 *   - No GitHub App installation yet: one button, "Give read access to your repositories" (the GitHub App install,
 *     which comes back here through /connect/callback), with one sentence on what read access means.
 *   - An installation: every repository it can reach, each with "Add" (or "Added"), and a search box when there are
 *     many. Adding starts the first scan, whose progress shows below with real numbers (components/scanWatch.ts).
 *   - GitLab, Bitbucket, Azure DevOps and Gitea: connected with a token (components/connectHost.ts), listed the same way.
 *   - Always: one field, "or paste a public GitHub link".
 *   - The installation's limits (VC_LIMITS) answer in plain words, inline.
 *
 * `?url=<link>`: the link is filled in; a repository already here opens its report.
 */
import { ApiError, type Connection, type RemoteRepo, type Repo } from '../../api/types.js';
import { fill, h } from '../dom.js';
import { renderError, renderExplained } from '../errors.js';
import { connectHostForm } from '../components/connectHost.js';
import { scanWatch } from '../components/scanWatch.js';
import { hostEnabled } from '../flags.js';
import { PROVIDER_LABEL, plural } from '../model.js';
import { checkRepoUrl } from '../repoUrl.js';
import { busy, errorSlot, loading, pageHeader, type AppContext } from '../ui.js';
import { repoReportPath } from './repoReport.js';

export const ADD_REPO_PATH = '/repos/add';
const MAX_PAGES = 20;

/** Above this many repositories the list gets a search box. */
export const SEARCH_FROM = 8;

async function allRepos(ctx: AppContext): Promise<Repo[]> {
  const out: Repo[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < MAX_PAGES; i++) {
    const page = await ctx.api.listRepos(cursor);
    out.push(...page.items);
    if (!page.nextCursor) break;
    cursor = page.nextCursor;
  }
  return out;
}

/** The workspace's repository for this address: added by link ("github.com/owner/repo") or through a connection ("owner/repo"). */
export function findRepo(repos: readonly Repo[], host: string, path: string): Repo | undefined {
  const p = path.toLowerCase();
  const full = `${host}/${p}`;
  return repos.find((r) => {
    const ref = r.ref.toLowerCase().replace(/\.git$/, '');
    if (ref === full) return true;
    const repoHost = (r.host ?? '').toLowerCase().replace(/^https?:\/\//, '').replace(/\/+$/, '');
    if (ref === p && repoHost === host) return true;
    return host === 'github.com' && r.provider === 'github' && !r.host && ref === p;
  });
}

/** Plain words for the errors this page can meet, falling back to the shared catalogue. */
function explainAddError(e: unknown): HTMLElement {
  if (e instanceof ApiError && (e.code === 'not_a_git_repository' || e.code === 'repo_not_found')) {
    return renderExplained({ message: 'We could not find a public repository at that link.', next: 'Check the link. If the repository is private, give us read access with the button above.' });
  }
  if (e instanceof ApiError && e.code === 'feature_disabled') {
    return renderExplained({ message: 'Only public GitHub links can be added this way for now.', next: 'Paste a link like https://github.com/owner/repo, or give us read access with the button above.' });
  }
  return renderError(e);
}

export async function showAddRepo(ctx: AppContext, el: HTMLElement, route: { url?: string }): Promise<void> {
  fill(el, pageHeader('Add repositories'), loading());
  let repos: Repo[];
  let connections: Connection[];
  try {
    [repos, connections] = await Promise.all([allRepos(ctx), ctx.api.listConnections().catch(() => [] as Connection[])]);
  } catch (e) {
    if (ctx.alive()) fill(el, pageHeader('Add repositories'), renderError(e));
    return;
  }
  if (!ctx.alive()) return;

  // A linked repository that is already here opens its report.
  const linked = route.url ? checkRepoUrl(route.url, ctx.flags) : undefined;
  if (linked?.ok) {
    const existing = findRepo(repos, linked.host, linked.path);
    if (existing) {
      ctx.announce(`${linked.path} is already in this workspace.`);
      ctx.navigate(repoReportPath(existing.id), { replace: true });
      return;
    }
  }
  if (!ctx.canManage) {
    fill(
      el,
      pageHeader('Add repositories'),
      renderExplained({
        message: linked?.ok ? `${linked.path} is not in this workspace, and only owners and admins add repositories.` : 'Only workspace owners and admins add repositories.',
        next: 'Ask one of them to add it.',
        action: { label: 'Open the report', href: '/' },
      }),
    );
    return;
  }

  const github = connections.filter((c) => c.provider === 'github');
  const others = connections.filter((c) => c.provider !== 'github' && c.provider !== 'generic' && hostEnabled(ctx.flags, c.provider));
  const watched = scanWatch(ctx);
  const errors = errorSlot();
  const added = (r: Repo) => {
    repos = [...repos, r];
    watched.watch([{ id: r.id, name: r.ref, reportHref: repoReportPath(r.id) }]);
    progress.hidden = false;
  };
  const isAdded = (fullName: string) => repos.find((r) => r.ref.toLowerCase() === fullName.toLowerCase());
  const progress = h('section', { class: 'add-progress', 'aria-labelledby': 'add-progress-title', hidden: true }, h('h2', { id: 'add-progress-title' }, 'Scanning'), watched.el, h('p', { class: 'muted' }, 'You can leave this page; scans keep running.'));

  // ---- paste a public link
  const pasteInput = h('input', { type: 'url', id: 'paste-link', name: 'git-url', inputmode: 'url', autocomplete: 'off', spellcheck: 'false', placeholder: 'https://github.com/owner/repo' }) as HTMLInputElement;
  if (route.url) pasteInput.value = route.url;
  const pasteErrors = h('div', { class: 'paste-errors' });
  const pasteButton = h('button', { type: 'submit', class: 'button' }, 'Add');
  const addLink = async (): Promise<void> => {
    fill(pasteErrors);
    errors.clear();
    const checked = checkRepoUrl(pasteInput.value, ctx.flags);
    if (!checked.ok) {
      fill(pasteErrors, renderExplained({ message: checked.error, next: 'Paste a link like https://github.com/owner/repo.' }));
      pasteInput.focus();
      return;
    }
    const existing = findRepo(repos, checked.host, checked.path);
    if (existing) {
      fill(pasteErrors, renderExplained({ message: `${checked.path} is already in this workspace.`, next: 'Open its report.', action: { label: 'Open the report', href: repoReportPath(existing.id) } }));
      return;
    }
    try {
      const r = await ctx.api.addRepoByUrl({ gitUrl: checked.url, environment: 'prod' });
      const a = r.added[0];
      if (!a) throw new ApiError(409, 'already added', 'repo_exists');
      pasteInput.value = '';
      ctx.announce(`${checked.path} was added. Its first scan is running.`);
      added(a);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'repo_exists') {
        const id = typeof e.details['targetId'] === 'string' ? e.details['targetId'] : undefined;
        if (id) return void ctx.navigate(repoReportPath(id), { replace: true });
      }
      fill(pasteErrors, explainAddError(e));
      throw e;
    }
  };
  const pasteForm = h(
    'form',
    { class: 'paste-form', novalidate: true },
    h('label', { for: 'paste-link' }, 'Or paste a public GitHub link'),
    h('div', { class: 'inline-field' }, pasteInput, pasteButton),
    pasteErrors,
  );
  pasteForm.addEventListener('submit', (e) => {
    e.preventDefault();
    void busy(pasteButton, 'Adding…', addLink).catch(() => undefined);
  });

  // ---- the GitHub installation
  const appMissing = ctx.session.gitHosts !== undefined && ctx.session.gitHosts.github !== true;
  const installButton = (label: string, primary: boolean) => {
    const b = h('button', { type: 'button', class: `button${primary ? ' primary big' : ''}`, 'data-install': '' }, label);
    b.addEventListener('click', () => {
      // Once the App is installed, GitHub's page for changing its repositories never sends
      // people back (no Setup URL redirect while it asks for user authorization). So "more repositories" opens GitHub
      // in a new tab, this page stays, and the list reloads when the person comes back to it.
      const tab = primary ? null : ctx.openTab();
      void busy(b, 'Opening GitHub…', async () => {
        const r = await ctx.api.startConnection({ provider: 'github' });
        if (r.flow === 'redirect' && tab) {
          tab.go(r.url);
          awaitReturn(b);
        } else {
          tab?.close();
          if (r.flow === 'redirect') ctx.redirect(r.url);
          else if (r.flow === 'created') ctx.restart(ADD_REPO_PATH).catch(() => undefined);
        }
      }).catch((e: unknown) => {
        tab?.close();
        errors.show(e);
      });
    });
    return b;
  };
  /** After GitHub opened in a new tab: a note with a reload button, and the list reloads when this tab is back in focus. */
  const awaitReturn = (button: HTMLElement) => {
    const reload = () => {
      window.removeEventListener('focus', reload);
      if (ctx.alive()) ctx.navigate(ADD_REPO_PATH, { replace: true });
    };
    window.addEventListener('focus', reload);
    const again = h('button', { type: 'button', class: 'button' }, 'Reload the list');
    again.addEventListener('click', reload);
    const note = h('p', { class: 'more-access returned', role: 'status' }, 'GitHub opened in a new tab. Pick the repositories there and save, then switch back to this tab: the list updates by itself. New repositories are not scanned until you press Add next to them. ', again);
    button.closest('.more-access')?.replaceWith(note);
  };
  const accessSentence = h(
    'p',
    { class: 'muted access-note' },
    'Read-only: we read your dependency files and CODEOWNERS, and cannot change your repositories.',
  );

  let githubSection: HTMLElement | null = null;
  if (appMissing) {
    githubSection = null;
  } else if (!github.length) {
    githubSection = h('section', { class: 'install-panel', 'aria-labelledby': 'install-title' }, h('h2', { id: 'install-title', class: 'visually-hidden' }, 'Your GitHub repositories'), installButton('Give read access to your repositories', true), accessSentence);
  } else {
    githubSection = h('section', { class: 'remote-repos', 'aria-labelledby': 'remote-title' }, h('h2', { id: 'remote-title' }, 'Your GitHub repositories'), loading('Loading your repositories…'));
    void loadRemote(ctx, github, githubSection, {
      id: 'remote', name: 'GitHub', added, errors, isAdded,
      empty: 'Our GitHub App cannot see any repository yet. Give it access to some, then come back.',
      more: h('p', { class: 'more-access' }, 'Missing one? ', installButton('Give access to more repositories', false), h('span', { class: 'muted small' }, ' GitHub opens in a new tab. After you save there, switch back to this tab and press Add next to the repository to start its first scan.')),
    });
  }
  const otherSections = others.map((c, i) => {
    const name = `${PROVIDER_LABEL[c.provider]}${c.host ? ` (${c.host.replace(/^https:\/\//, '')})` : ''}`;
    const section = h('section', { class: 'remote-repos', 'aria-labelledby': `other-${i}-title`, 'data-connection': c.id }, h('h2', { id: `other-${i}-title` }, `Your ${name} repositories`), loading('Loading your repositories…'));
    void loadRemote(ctx, [c], section, { id: `other-${i}`, name, added, errors, isAdded, empty: 'This token cannot see any repository. Check its scopes, or connect with another one.', more: null });
    return section;
  });

  fill(
    el,
    pageHeader('Add repositories', 'We check them every day for known security problems.'),
    errors.el,
    // The scans of what was just added show first, so the person sees work start where they clicked.
    progress,
    githubSection,
    ...otherSections,
    connectHostForm(ctx, () => ctx.navigate(ADD_REPO_PATH, { replace: true })),
    h('section', { class: 'paste-panel', 'aria-label': 'Add by link' }, pasteForm),
  );

  if (route.url && linked && !linked.ok) fill(pasteErrors, renderExplained({ message: linked.error, next: 'Paste a link like https://github.com/owner/repo.' }));
}

/** The repositories these connections can reach, with Add / Added, and search when there are many. */
async function loadRemote(
  ctx: AppContext,
  conns: Connection[],
  section: HTMLElement,
  o: {
    /** Prefix of the element ids in this section. */
    id: string;
    /** Whose repositories: "GitHub", "GitLab (gitlab.example.com)". */
    name: string;
    added: (r: Repo) => void;
    errors: ReturnType<typeof errorSlot>;
    /** Said when the connection reaches no repository at all. */
    empty: string;
    /** Shown under the list. */
    more: HTMLElement | null;
    isAdded: (fullName: string) => Repo | undefined;
  },
): Promise<void> {
  const rows: { c: Connection; r: RemoteRepo }[] = [];
  try {
    for (const c of conns) {
      let cursor: string | undefined;
      for (let i = 0; i < MAX_PAGES; i++) {
        const page = await ctx.api.listRemoteRepos(c.id, undefined, cursor);
        rows.push(...page.items.map((r) => ({ c, r })));
        if (!page.nextCursor) break;
        cursor = page.nextCursor;
      }
    }
  } catch (e) {
    if (ctx.alive()) fill(section, h('h2', { id: `${o.id}-title` }, `Your ${o.name} repositories`), renderError(e, `We could not list your ${o.name} repositories`));
    return;
  }
  if (!ctx.alive()) return;
  rows.sort((a, b) => (a.r.fullName.toLowerCase() < b.r.fullName.toLowerCase() ? -1 : 1));
  let query = '';
  const search = h('input', { type: 'search', id: `${o.id}-search`, name: 'q', autocomplete: 'off', placeholder: 'Search your repositories' }) as HTMLInputElement;
  const list = h('ul', { class: 'add-list' });
  const count = h('p', { class: 'muted small', role: 'status' });
  const draw = () => {
    const shown = rows.filter(({ r }) => !query || r.fullName.toLowerCase().includes(query));
    count.textContent = query ? `${plural(shown.length, 'repository matches', 'repositories match')}.` : '';
    fill(
      list,
      shown.length
        ? shown.map(({ c, r }) => {
            const here = r.alreadyAdded || !!o.isAdded(r.fullName);
            let action: HTMLElement;
            if (here) action = h('span', { class: 'added-mark' }, '✓ Added');
            else if (r.archived) action = h('span', { class: 'muted small' }, 'Archived');
            else {
              const b = h('button', { type: 'button', class: 'button', 'aria-label': `Add ${r.fullName}` }, 'Add');
              b.addEventListener('click', () =>
                void busy(b, 'Adding…', () => ctx.api.addRepos([{ connectionId: c.id, fullName: r.fullName, environment: 'prod', internetFacing: false }])).then(
                  (res) => {
                    const a = res.added[0];
                    if (a) {
                      o.added(a);
                      ctx.announce(`${r.fullName} was added. Its first scan is running.`);
                    }
                    draw();
                  },
                  (e: unknown) => o.errors.show(e),
                ),
              );
              action = b;
            }
            return h('li', { class: `add-row${here ? ' is-added' : ''}` }, h('span', { class: 'repo-name' }, r.fullName), h('span', { class: 'muted small' }, r.private ? 'Private' : 'Public'), action);
          })
        : h('li', { class: 'empty' }, rows.length ? 'No repository matches your search.' : o.empty),
    );
  };
  search.addEventListener('input', () => {
    query = search.value.trim().toLowerCase();
    draw();
  });
  draw();
  fill(
    section,
    h('h2', { id: `${o.id}-title` }, `Your ${o.name} repositories`),
    rows.length > SEARCH_FROM ? h('div', { class: 'field search-field' }, h('label', { for: `${o.id}-search`, class: 'visually-hidden' }, 'Search your repositories'), search) : null,
    count,
    list,
    o.more,
  );
}
