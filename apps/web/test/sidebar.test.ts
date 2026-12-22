// @vitest-environment happy-dom
/**
 * The left sidebar (daily pages), the profile menu (settings, operator pages, theme, sign-out), the icon rail
 * (remembered per browser), the drawer under 900 px, no scroll jump on navigation, and sign-in / sign-out through the
 * website's home page when the app knows it (self-hosted without a website keeps the app's /sign-in).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MockApiClient, type MockApiOptions } from '../src/api/mock.js';
import type { ApiClient } from '../src/api/types.js';
import { ALL_FLAGS_ON } from '../src/client/flags.js';
import { ALL_FLAGS_OFF } from './flag-sets.js';
import { mountApp, type MountedApp, type MountOptions } from '../src/client/app.js';
import { parseRoute } from '../src/client/router.js';
import { NAV_ITEMS, SIDEBAR_STORAGE_KEY, navFor } from '../src/client/sidebar.js';

const T0 = Date.parse('2026-06-01T09:00:00.000Z');

let root: HTMLElement;
let app: MountedApp | undefined;
let redirects: string[];
let scrolls: [number, number][];

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
  redirects = [];
  scrolls = [];
  try {
    window.localStorage.clear();
  } catch {
    /* ignore */
  }
  document.documentElement.removeAttribute('data-theme');
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.body.replaceChildren();
});

const mock = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect', 'watch', 'fix'], now: () => T0, ...o });
const operator = (o: MockApiOptions = {}) => mock({ roles: ['tenant-admin', 'platform-admin'], ...o });

async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
}

async function start(api: ApiClient, path = '/', extra: Partial<MountOptions> = {}): Promise<MountedApp> {
  app = mountApp(root, api, {
    path,
    history: false,
    listen: false,
    now: () => T0,
    pollMs: 3000,
    setTimeout: () => 0,
    redirect: (url) => redirects.push(url),
    scrollTo: (x, y) => scrolls.push([x, y]),
    ...extra,
  });
  await app.ready;
  await settle();
  return app;
}

const all = (sel: string) => [...document.querySelectorAll<HTMLElement>(sel)];
const one = <T extends HTMLElement = HTMLElement>(sel: string) => document.querySelector<T>(sel)!;
const labels = (sel: string) => all(sel).map((a) => a.textContent!.trim());
const sidebarLabels = () => labels('.sidebar nav a');
const menuLinks = () => labels('.profile-menu a[role="menuitem"]');
const key = (el: Element, k: string, init: KeyboardEventInit = {}) => el.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true, ...init }));
async function click(el: HTMLElement): Promise<void> {
  el.click();
  await settle();
}

describe('sidebar items', () => {
  it('short menu for a member: Overview, Findings, Reports, Repositories, Settings (Exports while comply is on); no Admin', async () => {
    await start(mock({ role: 'member' }));
    expect(one('.sidebar nav').getAttribute('aria-label')).toBe('Main');
    expect(sidebarLabels()).toEqual(['Overview', 'Findings', 'Assigned to me', 'Reports', 'Repositories', 'People', 'Exports', 'Settings']);
    expect(menuLinks()).toEqual([]);
    expect(labels('.profile-menu .menu-heading')).toEqual([]);
    // One dark theme: no theme choice in the menu.
    expect(all('.profile-menu [role="menuitemradio"]')).toEqual([]);
    expect(one('.profile-menu [data-sign-out]').textContent!.trim()).toBe('Sign out');
    // No top bar with tabs any more.
    expect(document.querySelector('.topbar')).toBeNull();
  });

  it('a platform operator also gets one Admin entry', async () => {
    await start(operator());
    expect(sidebarLabels()).toEqual(['Overview', 'Findings', 'Assigned to me', 'Reports', 'Repositories', 'People', 'Exports', 'Settings', 'Admin']);
    expect(menuLinks()).toEqual([]);
    expect(labels('.profile-menu .menu-heading')).toEqual([]);
  });

  it('flags off: Overview, Findings, Reports, Repositories, Settings only; the profile menu has no page links', async () => {
    await start(mock({ flags: ALL_FLAGS_OFF }));
    expect(sidebarLabels()).toEqual(['Overview', 'Findings', 'Assigned to me', 'Reports', 'Repositories', 'People', 'Settings']);
    expect(menuLinks()).toEqual([]);
    expect(labels('.profile-menu .menu-heading')).toEqual([]);
  });

  it('the profile button shows the avatar initial and the user name', async () => {
    await start(mock());
    const b = one('.profile-button');
    expect(b.querySelector('.avatar')!.textContent).toBe('Y');
    expect(b.querySelector('.profile-name')!.textContent).toBe('You');
    expect(b.getAttribute('aria-haspopup')).toBe('menu');
    expect(b.getAttribute('aria-expanded')).toBe('false');
  });

  it('the logo and workspace switcher sit at the top of the sidebar', async () => {
    await start(mock());
    expect(one('.sidebar .sidebar-top .brand').getAttribute('href')).toBe('/');
    expect(one('.sidebar .sidebar-switcher #workspace-switcher')).toBeTruthy();
  });
});

describe('aria-current', () => {
  it('marks the current page in the list', async () => {
    await start(mock(), '/');
    expect(all('.sidebar [aria-current="page"]').map((a) => a.textContent!.trim())).toEqual(['Overview']);
    expect(one('.profile-button').classList.contains('has-current')).toBe(false);
    await app!.navigate('/members');
    expect(all('.sidebar [aria-current="page"]').map((a) => a.textContent!.trim())).toEqual(['People']);
    await app!.navigate('/repos/add');
    expect(all('.sidebar [aria-current="page"]').map((a) => a.textContent!.trim())).toEqual(['Repositories']);
    await app!.navigate('/findings/f-1');
    expect(all('.sidebar [aria-current="page"]').map((a) => a.textContent!.trim())).toEqual(['Findings']);
  });
});

describe('every page stays reachable at its URL', () => {
  it('each navigation entry has a link and opens its page (operator)', async () => {
    // /admin/insights reads its own endpoint with fetch: answered here, never the network.
    vi.stubGlobal('fetch', async () => new Response(JSON.stringify({ error: 'not here' }), { status: 503, headers: { 'content-type': 'application/json' } }));
    await start(operator({ flags: ALL_FLAGS_ON }));
    const groups = navFor({ ...((await operator().getSession()) as object), flags: ALL_FLAGS_ON } as Parameters<typeof navFor>[0]);
    expect([...groups.main, ...groups.settings, ...groups.operator].map((n) => n.href)).toEqual(NAV_ITEMS.map((n) => n.href));
    for (const n of NAV_ITEMS) {
      const link = document.querySelector<HTMLAnchorElement>(`.sidebar a[href="${n.href}"]`);
      expect(link, n.href).toBeTruthy();
      await click(link!);
      expect(app!.path, n.href).toBe(n.href);
      expect(document.title, n.href).not.toMatch(/^Not found/);
      expect(parseRoute(n.href).view, n.href).not.toBe('not-found');
    }
  });

  it('pages without an entry keep their URLs', async () => {
    await start(mock());
    for (const p of ['/reports/audit', '/findings/f-1', '/repos/add', '/repos/t-web', '/settings/notifications', '/settings/members']) {
      await app!.navigate(p);
      expect(app!.path).toBe(p);
      expect(document.title, p).not.toMatch(/^Not found/);
    }
  });

  it('old addresses open where those pages live now', async () => {
    await start(mock());
    for (const [from, to] of [
      ['/onboarding', '/repos/add'],
      ['/onboarding?step=repos&connection=c1', '/repos/add'],
      ['/add-repo', '/repos/add'],
      ['/connections', '/settings'],
      ['/account', '/settings'],
    ] as const) {
      await app!.navigate(from);
      expect(app!.path, from).toBe(to);
      expect(document.title, from).not.toMatch(/^Not found/);
    }
  });
});

describe('collapse to an icon rail', () => {
  it('collapses and opens again; remembered per browser', async () => {
    await start(mock());
    const btn = one('.sidebar-collapse');
    expect(btn.getAttribute('aria-expanded')).toBe('true');
    expect(btn.getAttribute('aria-label')).toBe('Collapse sidebar');
    await click(btn);
    expect(root.classList.contains('sidebar-collapsed')).toBe(true);
    expect(window.localStorage.getItem(SIDEBAR_STORAGE_KEY)).toBe('collapsed');
    expect(one('.sidebar-collapse').getAttribute('aria-expanded')).toBe('false');
    expect(one('.sidebar-collapse').getAttribute('aria-label')).toBe('Expand sidebar');
    // Icons keep an accessible name (the label text) and a tooltip.
    for (const a of all('.sidebar nav a')) {
      expect(a.querySelector('svg')!.getAttribute('aria-hidden')).toBe('true');
      expect(a.textContent!.trim()).toBe(a.dataset['tip']);
    }

    app!.destroy();
    root.className = '';
    await start(mock());
    expect(root.classList.contains('sidebar-collapsed')).toBe(true);
    await click(one('.sidebar-collapse'));
    expect(root.classList.contains('sidebar-collapsed')).toBe(false);
    expect(window.localStorage.getItem(SIDEBAR_STORAGE_KEY)).toBeNull();
  });

  it('blocked storage: the sidebar still collapses for this page view', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('SecurityError');
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('SecurityError');
    });
    await start(mock());
    expect(root.classList.contains('sidebar-collapsed')).toBe(false);
    await click(one('.sidebar-collapse'));
    expect(root.classList.contains('sidebar-collapsed')).toBe(true);
  });
});

describe('drawer on narrow screens', () => {
  it('a menu button opens it; navigation closes it; Esc closes it and returns focus', async () => {
    await start(mock());
    const menu = one('.mobile-bar .menu-button');
    expect(menu.getAttribute('aria-label')).toBe('Open navigation');
    expect(menu.getAttribute('aria-controls')).toBe(one('.sidebar').id);
    await click(menu);
    expect(root.classList.contains('drawer-open')).toBe(true);
    expect(menu.getAttribute('aria-expanded')).toBe('true');
    expect(one('.sidebar').contains(document.activeElement)).toBe(true);
    await click(one('.sidebar nav a[href="/repos"]'));
    expect(app!.path).toBe('/repos');
    expect(root.classList.contains('drawer-open')).toBe(false);
    expect(menu.getAttribute('aria-expanded')).toBe('false');

    await click(menu);
    key(document.activeElement!, 'Escape');
    expect(root.classList.contains('drawer-open')).toBe(false);
    expect(document.activeElement).toBe(menu);

    await click(menu);
    await click(one('.sidebar-backdrop'));
    expect(root.classList.contains('drawer-open')).toBe(false);
  });

  it('the CSS makes it a drawer under 900 px', async () => {
    const { readFile } = await import('node:fs/promises');
    const { LAYOUT_CSS_PATH } = await import('../src/build.js');
    const css = await readFile(LAYOUT_CSS_PATH, 'utf8');
    expect(css).toContain('@media (max-width: 900px)');
    expect(css).toMatch(/\.drawer-open \.sidebar \{[^}]*visibility: visible/);
    expect(css).toMatch(/\.sidebar \{[^}]*position: fixed;[^}]*visibility: hidden/);
  });
});

describe('profile menu', () => {
  it('is a menu button: opens on click with focus on the first item, arrow keys, Home/End, Esc returns focus', async () => {
    await start(operator());
    const btn = one('.profile-button');
    const menu = one('.profile-menu');
    expect(menu.getAttribute('role')).toBe('menu');
    expect(btn.getAttribute('aria-controls')).toBe(menu.id);
    expect(menu.hidden).toBe(true);
    await click(btn);
    expect(menu.hidden).toBe(false);
    expect(btn.getAttribute('aria-expanded')).toBe('true');
    expect(document.activeElement!.textContent!.trim()).toBe('Sign out');
    for (const k of ['ArrowDown', 'ArrowUp', 'Home', 'End', 's']) {
      key(document.activeElement!, k);
      expect(document.activeElement!.textContent!.trim()).toBe('Sign out');
    }
    key(document.activeElement!, 'Escape');
    expect(menu.hidden).toBe(true);
    expect(btn.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(btn);
    // Arrow up on the button opens it on the last item.
    key(btn, 'ArrowUp');
    expect(menu.hidden).toBe(false);
    expect(document.activeElement!.textContent!.trim()).toBe('Sign out');
    key(document.activeElement!, 'Tab');
    expect(menu.hidden).toBe(true);
  });

  it('a click outside closes it', async () => {
    await start(mock());
    await click(one('.profile-button'));
    document.querySelector('main')!.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
    expect(one('.profile-menu').hidden).toBe(true);
  });

  it('one dark theme: no theme choice, and the app never sets data-theme', async () => {
    await start(mock());
    await click(one('.profile-button'));
    expect(all('.profile-menu [role="menuitemradio"]')).toEqual([]);
    expect(document.querySelector('.theme-toggle')).toBeNull();
    expect(document.documentElement.hasAttribute('data-theme')).toBe(false);
  });
});

describe('no scroll jump on navigation', () => {
  it('a navigation shows the page top and focuses the main heading without scrolling', async () => {
    const focusCalls: { el: Element; opts: FocusOptions | undefined }[] = [];
    const orig = HTMLElement.prototype.focus;
    vi.spyOn(HTMLElement.prototype, 'focus').mockImplementation(function (this: HTMLElement, opts?: FocusOptions) {
      focusCalls.push({ el: this, opts });
      orig.call(this, opts);
    });
    await start(mock(), '/');
    expect(scrolls).toEqual([]); // the first page view: the browser decides
    await click(one('.sidebar nav a[href="/repos"]'));
    expect(scrolls).toEqual([[0, 0]]);
    const h1 = one('main h1');
    expect(document.activeElement).toBe(h1);
    expect(h1.getAttribute('tabindex')).toBe('-1');
    const last = focusCalls.filter((c) => c.el === h1).at(-1)!;
    expect(last.opts).toEqual({ preventScroll: true });
    // No focus() call during navigation may scroll (every one passes preventScroll).
    expect(focusCalls.filter((c) => document.querySelector('main')!.contains(c.el) && !c.opts?.preventScroll)).toEqual([]);
  });

  it('announces the new page to screen readers', async () => {
    await start(mock(), '/');
    await click(one('.sidebar nav a[href="/repos"]'));
    await new Promise((r) => setTimeout(r, 80));
    expect(one('.route-announcer').textContent).toBe(`${one('main h1').textContent!.trim()}, page loaded`);
    expect(one('.route-announcer').getAttribute('aria-live')).toBe('polite');
  });

  it('back / forward: no jump to the top; the remembered position comes back once the page has loaded', async () => {
    await start(mock(), '/', { listen: true });
    window.history.replaceState({ vcScrollY: 640 }, '', '/repos');
    window.dispatchEvent(new PopStateEvent('popstate', { state: { vcScrollY: 640 } }));
    await settle();
    expect(app!.path).toBe('/repos');
    expect(scrolls).toEqual([[0, 640]]);
    window.history.replaceState(null, '', '/');
    window.dispatchEvent(new PopStateEvent('popstate', { state: null }));
    await settle();
    expect(scrolls).toEqual([[0, 640]]);
  });

  it('pushState remembers the scroll position of the page it leaves', async () => {
    window.history.replaceState(null, '', '/');
    await start(mock(), '/', { history: true });
    Object.defineProperty(window, 'scrollY', { value: 333, configurable: true });
    const replace = vi.spyOn(window.history, 'replaceState');
    await click(one('.sidebar nav a[href="/repos"]'));
    expect(replace.mock.calls[0]![0]).toEqual({ vcScrollY: 333 });
    expect(window.location.pathname).toBe('/repos');
    Object.defineProperty(window, 'scrollY', { value: 0, configurable: true });
  });
});

describe('sign-in and sign-out', () => {
  it('error states, the magic-link landing and the sign-in page', async () => {
    await start(mock({ signedIn: false }), '/sign-in?error=provider_denied');
    expect(redirects).toEqual([]);
    expect(document.querySelector('main')!.textContent).toMatch(/sign/i);
    app!.destroy();
    await start(mock({ signedIn: false }), '/sign-in/email?token=mock-magic-link-9');
    expect(redirects).toEqual([]);
    expect(document.title).toBe('Finish signing in · cvecatcher');
    app!.destroy();
    await start(mock({ signedIn: false }), '/sign-in?all=1&returnTo=%2Frepos');
    expect(redirects).toEqual([]);
    expect(document.title).toBe('Sign in · cvecatcher');
    expect(document.querySelector('.public-bar .brand')).toBeTruthy();
  });

  it('a signed-out deep link goes to /sign-in with the return path; signing out ends there', async () => {
    await start(mock({ signedIn: false }), '/repos');
    expect(redirects).toEqual([]);
    expect(app!.path).toBe('/sign-in?returnTo=%2Frepos');
    app!.destroy();
    const api = mock();
    await start(api, '/');
    await click(one('.profile-button'));
    await click(one('.profile-menu [data-sign-out]'));
    expect(redirects).toEqual(['/sign-in']);
  });
});
