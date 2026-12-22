/**
 * The web app shell: path routing (History API), the session, the left sidebar (workspace switcher, the daily
 * pages, the profile menu with settings, operator pages and sign-out), a live region for announcements, and one
 * view per route.
 * All data comes from an ApiClient, so tests run the whole app against MockApiClient.
 */
import type { Product, Team } from '@cvecatcher/contracts';
import { ApiError, type ApiClient, type Session } from '../api/types.js';
import { fill, h } from './dom.js';
import { renderError } from './errors.js';
import { ALL_FLAGS_ON, productsAllowed } from './flags.js';
import { renderEmailConsentCard } from './emailConsent.js';
import { ROLE_LABEL } from './model.js';
import { PUBLIC_VIEWS, TITLES, legacyHashPath, parseRoute, redirectFor, safeAppPath, type Route } from './router.js';
import { ADMIN_PAGES, isPlatformAdmin, renderSidebar, type SidebarParts } from './sidebar.js';
import { busy, errorSlot, field, modal, panel, type AppContext } from './ui.js';
import { showInvite, showMagicLink, showSignIn, type PublicContext } from './views/auth.js';
import { showFinding } from './views/finding.js';
import { showFindings } from './views/findings.js';
import { showMembers } from './views/members.js';
import { showNotifications } from './views/notifications.js';
import { showConnectCallback, stashCallback } from './views/connect.js';
import { showSettings } from './views/settings.js';
import { showReport } from './views/report.js';
import { showRepoReport } from './views/repoReport.js';
import { showScanReport, showScanReports } from './views/scanReports.js';
import { showAudit } from './views/audit.js';
import { showExports } from './views/exports.js';
import { showAddRepo } from './views/addRepo.js';
import { openSuggestDialog } from './components/suggest.js';
import { showRepoSettings, showRepos } from './views/repos.js';
import { showFlagAdmin } from './views/flags.js';
import { renderInsightsPage } from './admin/insights.js';

export { parseRoute };

export interface MountedApp {
  /** Renders the route for this path (and query). Resolves when its data has loaded. */
  show(path: string): Promise<void>;
  /** In-app navigation, as a click on a link does. */
  navigate(path: string, opts?: { replace?: boolean }): Promise<void>;
  /** Resolves when the session is known and the first route has rendered. */
  ready: Promise<void>;
  /** The path of the route on screen. */
  readonly path: string;
  destroy(): void;
}

export interface MountOptions {
  /** Initial path + query; default window.location. */
  path?: string;
  /** Listen to popstate (default true). */
  listen?: boolean;
  /** Use history.pushState (default true). Tests keep the jsdom location untouched. */
  history?: boolean;
  /** Full-page navigation (Git host, sign-in). Default window.location.assign. */
  redirect?: (url: string) => void;
  /** A new tab opened inside a click (AppContext.openTab). Default window.open; tests record the URLs. */
  openTab?: () => { go(url: string): void; close(): void } | null;
  now?: () => number;
  pollMs?: number;
  setTimeout?: (fn: () => void, ms: number) => unknown;
  /** Scroll the window (default window.scrollTo). Tests record the calls. */
  scrollTo?: (x: number, y: number) => void;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

const NO_SESSION: Session = { tenantId: '', tenantName: '', products: ['detect'], roles: [], entitlementsKnown: false, workspaces: [], flags: ALL_FLAGS_ON };

export function mountApp(root: HTMLElement, api: ApiClient, opts: MountOptions = {}): MountedApp {
  const useHistory = opts.history !== false;
  const redirect = opts.redirect ?? ((url: string) => window.location.assign(url));
  const openTab = opts.openTab ?? (() => {
    const w = window.open('', '_blank');
    if (!w) return null;
    w.opener = null;
    return { go: (url: string) => void w.location.replace(url), close: () => w.close() };
  });
  const now = opts.now ?? (() => Date.now());
  const timer = opts.setTimeout ?? ((fn: () => void, ms: number) => window.setTimeout(fn, ms));
  let session: Session | undefined;
  let teams: Team[] = [];
  let current = '/';
  let renderSeq = 0;
  let firstRender = true;
  const scrollTo = opts.scrollTo ?? ((x: number, y: number) => window.scrollTo(x, y));

  const main = h('main', { id: 'main', tabindex: '-1' });
  const live = h('div', { class: 'toast', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' });
  // Route changes are announced here (screen readers only), not in the visible toast.
  const routeLive = h('div', { class: 'visually-hidden route-announcer', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' });
  const banner = h('div', { class: 'banners' });
  // The one-time e-mail opt-in card on the first signed-in screen (until answered once).
  const consentSlot = h('div', { class: 'feedback-slot consent-slot' });
  let consentAnswered = false;
  // Signed out (sign-in, magic-link landing, invite): a slim bar with the logo.
  const publicBar = h('header', { class: 'public-bar' });
  const sidebarSlot = h('div', { class: 'sidebar-slot' });
  const mobileSlot = h('div', { class: 'mobile-slot' });
  let chrome: SidebarParts | undefined;
  const skip = h('a', { class: 'skip-link', href: '#main' }, 'Skip to content');
  skip.addEventListener('click', (e) => {
    e.preventDefault();
    main.focus({ preventScroll: true });
  });
  // "Suggest a feature / report a problem" in the footer, for signed-in people.
  const suggest = h('button', { type: 'button', class: 'button subtle small suggest-button', hidden: true }, 'Suggest a feature or report a problem');
  suggest.addEventListener('click', () => openSuggestDialog({ api, trigger: suggest, announce: (m) => announce(m) }));
  root.classList.add('app-shell');
  root.replaceChildren(
    skip,
    sidebarSlot,
    h(
      'div',
      { class: 'app-body' },
      mobileSlot,
      publicBar,
      banner,
      consentSlot,
      main,
      h('footer', { class: 'footer' }, h('div', { class: 'footer-row' }, suggest)),
    ),
    live,
    routeLive,
  );

  let liveTimer: unknown;
  const announce = (message: string) => {
    live.textContent = message;
    live.classList.add('visible');
    if (liveTimer) clearTimeout(liveTimer as number);
    liveTimer = setTimeout(() => live.classList.remove('visible'), 6000);
  };

  const role = () => session?.role;
  const isManager = () => (role() ? role() === 'owner' || role() === 'admin' : !!session?.roles.some((r) => r === 'tenant-admin' || r === 'security-admin'));
  const isOwner = () => (role() ? role() === 'owner' : !!session?.roles.includes('tenant-admin'));
  const canAct = () => (role() ? role() !== 'viewer' : !(session?.roles.length === 1 && session.roles[0] === 'viewer'));

  const signOut = (trigger: HTMLElement) => {
    trigger.setAttribute('aria-busy', 'true');
    void api.signOut().then(
      () => redirect('/sign-in'),
      (e: unknown) => {
        trigger.removeAttribute('aria-busy');
        showBanner(e);
        trigger.focus();
      },
    );
  };

  const renderHeader = () => {
    suggest.hidden = !session;
    chrome?.destroy();
    chrome = undefined;
    root.classList.toggle('signed-out', !session);
    if (!session) {
      const brand = h('a', { class: 'brand', href: '/' }, h('span', { class: 'logo', 'aria-hidden': 'true' }), h('span', null, 'cvecatcher'));
      fill(publicBar, brand);
      fill(sidebarSlot);
      fill(mobileSlot);
      return;
    }
    fill(publicBar);
    const s = session;
    const switcher = s.workspaces.length
      ? (() => {
          const sel = h(
            'select',
            { id: 'workspace-switcher', name: 'workspace' },
            s.workspaces.map((w) => h('option', { value: w.tenantId }, `${w.name ?? 'Unnamed workspace'} (${ROLE_LABEL[w.role].toLowerCase()})`)),
            h('option', { value: '__new' }, 'New workspace…'),
          );
          sel.value = s.tenantId;
          sel.addEventListener('change', () => {
            const v = sel.value;
            sel.value = s.tenantId;
            if (v === '__new') return newWorkspace(sel);
            void api.switchWorkspace(v).then(
              () => restart('/'),
              (e: unknown) => showBanner(e),
            );
          });
          return h('div', { class: 'switcher' }, h('label', { for: 'workspace-switcher', class: 'visually-hidden' }, 'Workspace'), sel);
        })()
      : s.tenantName
        ? h('span', { class: 'tenant' }, s.tenantName)
        : null;
    chrome = renderSidebar(s, { shell: root, switcher, onSignOut: signOut });
    fill(sidebarSlot, chrome.sidebar, chrome.backdrop);
    fill(mobileSlot, chrome.mobileBar);
    chrome.setCurrent(parseRoute(current).view);
    void refreshAssigned();
  };

  /** The "Assigned to me" count (in-app only). Opening the page resets it on the server. */
  const refreshAssigned = async (): Promise<void> => {
    const s = session;
    const onAssigned = () => parseRoute(current).view === 'assigned';
    if (!s?.personRef || !chrome || onAssigned()) return;
    const ui = chrome;
    const n = await api.getNewAssignments().catch(() => 0);
    if (ui === chrome && !onAssigned()) ui.setBadge('/assigned', n);
  };

  const showBanner = (e: unknown) => fill(banner, h('div', { class: 'banner-error' }, renderError(e), h('button', { type: 'button', class: 'button subtle small', onclick: () => fill(banner) }, 'Dismiss')));

  const newWorkspace = (trigger: HTMLElement) => {
    const name = h('input', { type: 'text', name: 'workspace-name', required: true, maxlength: 200, autocomplete: 'organization' }) as HTMLInputElement;
    const errs = errorSlot();
    const submit = h('button', { type: 'submit', class: 'button primary' }, 'Create workspace');
    const form = h('form', { novalidate: true }, field('Workspace name', name, 'Usually your company or team.'), errs.el, h('div', { class: 'form-actions' }, submit));
    const m = modal('New workspace', form, { returnFocus: trigger });
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      if (!name.value.trim()) return void errs.show(new ApiError(400, '', 'invalid_input'));
      void busy(submit, 'Creating…', () => api.createWorkspace(name.value.trim())).then(
        () => {
          m.close();
          void restart('/repos/add');
        },
        (err: unknown) => errs.show(err),
      );
    });
  };

  const loadSession = async (): Promise<unknown> => {
    try {
      session = await api.getSession();
    } catch (e) {
      session = undefined;
      teams = [];
      return e instanceof ApiError && e.status === 401 ? undefined : e;
    }
    teams = await api.listTeams().catch(() => [] as Team[]);
    fill(banner, session.entitlementsKnown ? null : h('p', { class: 'banner', role: 'status' }, 'Product entitlements could not be read; showing Detect features only.'));
    return undefined;
  };

  const restart = async (path: string): Promise<void> => {
    const err = await loadSession();
    renderHeader();
    if (err) {
      fill(main, h('section', { class: 'panel' }, h('h1', null, 'Could not load cvecatcher'), renderError(err)));
      return;
    }
    await navigate(path, { replace: true });
  };

  const setUrl = (path: string, replace: boolean) => {
    if (!useHistory) return;
    try {
      if (replace) window.history.replaceState(null, '', path);
      else {
        // Remember where the page we leave was scrolled to, so Back can restore it once its data has loaded
        // (the browser's own restoration runs before an async page has its height, and would land at the top).
        window.history.replaceState({ ...(isRecord(window.history.state) ? window.history.state : {}), vcScrollY: Math.round(window.scrollY) }, '');
        window.history.pushState(null, '', path);
      }
    } catch {
      /* sandboxed frame: routing still works without the address bar */
    }
  };

  const navigate = async (path: string, o: { replace?: boolean } = {}): Promise<void> => {
    setUrl(path, o.replace === true);
    await show(path);
  };

  /**
   * Renders a route. `restoring`: a back/forward (popstate), where the browser restores the scroll position itself.
   * Any other navigation after the first shows the page from its top (the old main.focus() without
   * preventScroll scrolled the header out of view).
   */
  const show = async (path: string, o: { restoring?: boolean; scrollY?: number } = {}): Promise<void> => {
    // Old addresses (Dashboard, onboarding, /add-repo, Connections) open where those pages live now.
    const moved = redirectFor(path);
    if (moved !== undefined && moved !== path) return navigate(moved, { replace: true });
    const route = parseRoute(path);
    const seq = ++renderSeq;
    current = path;
    const focus = !firstRender;
    firstRender = false;
    document.querySelectorAll('.dialog-layer').forEach((d) => d.remove());
    if (!session && !PUBLIC_VIEWS.has(route.view)) {
      let back = path && path !== '/' ? path : undefined;
      // WP-140 (owner): GitHub sent a signed-out person back from installing the App. Keep the installation (this tab,
      // sessionStorage) through sign-in instead of putting the one-time code into the sign-in links.
      if (route.view === 'connect-callback') {
        stashCallback(route.params, now());
        back = '/connect/callback';
      }
      return navigate(`/sign-in${back ? `?returnTo=${encodeURIComponent(back)}` : ''}`, { replace: true });
    }
    if (session && route.view === 'sign-in') return navigate(safeAppPath(route.returnTo, '/'), { replace: true });
    document.title = `${TITLES[route.view]} · cvecatcher`;
    chrome?.setCurrent(route.view);
    chrome?.closeOverlays();
    // New assignments show up on the next page change (no polling).
    if (session && route.view !== 'assigned') void refreshAssigned();
    if (focus && !o.restoring) scrollTo(0, 0);
    const alive = () => seq === renderSeq;
    const base = {
      api,
      navigate: (p: string, x?: { replace?: boolean }) => void navigate(p, x),
      redirect,
      openTab,
      replaceUrl: (p: string) => {
        setUrl(p, true);
        if (alive()) current = p;
      },
      restart,
      alive,
    };
    const el = h('div', { class: `view view-${route.view}` });
    main.replaceChildren(el);
    fill(consentSlot);
    const run = async () => {
      if (PUBLIC_VIEWS.has(route.view)) {
        const pub: PublicContext = { ...base, signedIn: !!session };
        if (route.view === 'sign-in') return showSignIn(pub, el, route);
        if (route.view === 'magic-link') return showMagicLink(pub, el, route.token);
        if (route.view === 'invite') return showInvite(pub, el, route);
      }
      const s = session ?? NO_SESSION;
      const ctx: AppContext = {
        ...base,
        session: s,
        teams,
        // A product whose flag is off is treated as not held (Fix needs auto-fix, Comply needs comply).
        entitled: new Set<Product>(productsAllowed(s.products, s.flags)),
        flags: s.flags,
        canManage: isManager(),
        isOwner: isOwner(),
        canAct: canAct(),
        now,
        pollMs: opts.pollMs ?? 3000,
        setTimeout: timer,
        announce,
      };
      if (session && !consentAnswered && !route.view.startsWith('admin')) void renderEmailConsentCard(ctx, consentSlot, () => { consentAnswered = true; });
      const notFound = () => void el.replaceChildren(panel('Page not found', 'Use the menu to pick a page.'));
      /** The operator pages share one "Admin" menu entry; tabs switch between them. */
      const adminTabs = (view: Route['view']) =>
        h('nav', { class: 'tabs', 'aria-label': 'Admin pages' }, ADMIN_PAGES.map((a) => h('a', { href: a.href, class: 'tab', 'aria-current': a.view === view ? 'page' : null }, a.label)));
      const admin = async (render: (into: HTMLElement) => Promise<void> | void) => {
        if (!isPlatformAdmin(s)) return notFound();
        const body = h('div');
        el.replaceChildren(adminTabs(route.view), body);
        await render(body);
      };
      switch (route.view) {
        case 'report':
          return showReport(ctx, el);
        case 'findings':
          return showFindings(ctx, el, route.query);
        case 'assigned':
          if (!s.personRef) return notFound();
          chrome?.setBadge('/assigned', 0);
          void api.markAssignmentsSeen().catch(() => undefined);
          return showFindings(ctx, el, '', undefined, { assignedToMe: true });
        case 'scan-reports':
          return showScanReports(ctx, el, route.repo);
        case 'scan-report':
          return showScanReport(ctx, el, route.id);
        case 'finding':
          return showFinding(ctx, el, route.id);
        case 'repo-report':
          return showRepoReport(ctx, el, route.repo, route.query);
        case 'repo-settings':
          return showRepoSettings(ctx, el, route.repo);
        case 'audit':
          if (!ctx.flags.comply) return notFound();
          return showAudit(ctx, el, route.repo);
        case 'exports':
          // Exports and compliance stay hidden while `comply` is off.
          if (!ctx.flags.comply) return notFound();
          return showExports(ctx, el);
        case 'connect-callback':
          return showConnectCallback(ctx, el, route.params);
        case 'add-repo':
          return showAddRepo(ctx, el, route);
        case 'repos':
          return showRepos(ctx, el);
        case 'settings':
          return showSettings(ctx, el, { onSignOut: signOut });
        case 'members':
          return showMembers(ctx, el);
        case 'notifications':
          return showNotifications(ctx, el);
        case 'admin-flags':
          return admin((into) => showFlagAdmin(ctx, into));
        case 'admin-insights':
          // Aggregates across workspaces (cells under 3 workspaces withheld); read-only GET, same-origin cookie.
          return admin((into) => renderInsightsPage(into, { fetch: (url, init) => globalThis.fetch(url, init) }));
        default:
          return notFound();
      }
    };
    try {
      await run();
    } catch (e) {
      if (alive()) fill(el, h('section', { class: 'panel' }, h('h1', null, 'Something went wrong'), renderError(e)));
    }
    if (focus && alive()) {
      if (!main.contains(document.activeElement)) {
        // Focus moves into the page for keyboard and screen-reader users, without scrolling (preventScroll).
        const auto = main.querySelector<HTMLElement>('[data-autofocus]');
        const heading = main.querySelector<HTMLElement>('h1');
        const target = auto ?? heading ?? main;
        if (target === heading && !heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1');
        target.focus({ preventScroll: true });
      }
      announceRoute(main.querySelector('h1')?.textContent?.trim() || TITLES[route.view]);
      if (o.restoring && o.scrollY !== undefined && o.scrollY > 0) scrollTo(0, o.scrollY);
    }
  };

  let routeTimer: unknown;
  const announceRoute = (title: string) => {
    // Cleared first, so the same title twice in a row is still read out.
    routeLive.textContent = '';
    if (routeTimer) clearTimeout(routeTimer as number);
    routeTimer = setTimeout(() => (routeLive.textContent = `${title}, page loaded`), 50);
  };

  /** Same-origin links navigate inside the app; /v1 (sign-in) and marked links are full page loads. */
  const onClick = (e: MouseEvent) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = (e.target as Element | null)?.closest?.('a');
    if (!a || (!root.contains(a) && !a.closest('.dialog-layer')) || a.target || a.hasAttribute('download') || a.hasAttribute('data-full-nav')) return;
    const href = a.getAttribute('href');
    if (!href || !href.startsWith('/') || href.startsWith('//') || href.startsWith('/v1/')) return;
    e.preventDefault();
    void navigate(href);
  };
  root.addEventListener('click', onClick);
  // Dialogs live under document.body, outside root: their in-app links navigate too.
  const onBodyClick = (e: MouseEvent) => {
    const a = (e.target as Element | null)?.closest?.('.dialog-layer a');
    if (a) onClick(e);
  };
  document.addEventListener('click', onBodyClick);
  const onPop = (e: PopStateEvent) => {
    // The popped entry's state (history.state is the same entry once popstate fires).
    const st: unknown = e.state ?? window.history.state;
    const y = isRecord(st) && typeof st['vcScrollY'] === 'number' ? st['vcScrollY'] : undefined;
    void show(window.location.pathname + window.location.search, { restoring: true, ...(y !== undefined ? { scrollY: y } : {}) });
  };
  if (opts.listen !== false) window.addEventListener('popstate', onPop);

  const ready = (async () => {
    let initial = opts.path ?? window.location.pathname + window.location.search;
    const legacy = opts.path === undefined ? legacyHashPath(window.location.hash) : undefined;
    if (legacy) {
      initial = legacy;
      setUrl(legacy, true);
    }
    const err = await loadSession();
    renderHeader();
    if (err && !PUBLIC_VIEWS.has(parseRoute(initial).view)) {
      fill(main, h('section', { class: 'panel' }, h('h1', null, 'Could not load cvecatcher'), renderError(err), h('p', null, h('button', { type: 'button', class: 'button', onclick: () => void restart(initial) }, 'Try again'))));
      return;
    }
    await show(initial);
  })();

  return {
    show,
    navigate,
    ready,
    get path() {
      return current;
    },
    destroy() {
      chrome?.destroy();
      if (routeTimer) clearTimeout(routeTimer as number);
      document.querySelectorAll('.dialog-layer').forEach((d) => d.remove());
      root.removeEventListener('click', onClick);
      document.removeEventListener('click', onBodyClick);
      window.removeEventListener('popstate', onPop);
      root.replaceChildren();
    },
  };
}
