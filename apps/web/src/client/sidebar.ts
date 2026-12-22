/**
 * The app's left sidebar (replaces the top-bar tabs).
 *   top     logo, collapse button, workspace switcher
 *   main    the short menu: Overview, Findings, Reports, Repositories, Settings, and Admin for platform admins
 *   bottom  the profile button (avatar initial + name) opening a menu with Settings and Sign out.
 *           The app has one dark theme, so there is no theme choice.
 * Wide screens: the sidebar collapses to an icon rail (remembered per browser). Under 900 px it is a drawer behind a
 * menu button in a slim top bar and closes after navigation. Every page keeps its URL; the router does not change.
 */
import type { Session } from '../api/types.js';
import { h, icon, uid, type IconName } from './dom.js';
import type { Route } from './router.js';

export type NavGroup = 'main' | 'settings' | 'operator';

export interface NavItem {
  href: string;
  label: string;
  icon: IconName;
  group: NavGroup;
  /** Routes that mark this item as the current page. */
  views: Route['view'][];
  /** Shown only for sessions it accepts (operator pages for platform admins). */
  when?: (s: Session) => boolean;
}

export const isPlatformAdmin = (s: Session): boolean => s.roles.includes('platform-admin');

/**
 * Every signed-in page with a navigation entry. Order within a group is the order on screen.
 * WP-140 short menu: Report, Repositories, Settings (plus Admin for platform admins only). The Dashboard merged into
 * Report (QA S8); add-repo, connections, members and notifications live under Repositories and Settings.
 */
export const NAV_ITEMS: readonly NavItem[] = [
  // "Findings is the working list; everything else is information". The home page is a short
  // overview; Reports keeps the saved report of every scan.
  { href: '/', label: 'Overview', icon: 'report', group: 'main', views: ['report'] },
  { href: '/findings', label: 'Findings', icon: 'list', group: 'main', views: ['findings', 'finding'] },
  // Findings assigned to me or my teams; the badge counts new ones since I last opened it.
  { href: '/assigned', label: 'Assigned to me', icon: 'check', group: 'main', views: ['assigned'], when: (s) => !!s.personRef },
  { href: '/reports', label: 'Reports', icon: 'report', group: 'main', views: ['scan-reports', 'scan-report', 'audit'] },
  { href: '/repos', label: 'Repositories', icon: 'repos', group: 'main', views: ['repos', 'repo-report', 'repo-settings', 'add-repo', 'connect-callback'] },
  // People (invite, roles, teams) is its own entry; under Settings nobody found it.
  { href: '/people', label: 'People', icon: 'members', group: 'main', views: ['members'], when: (s) => !!s.user },
  // Exports (SBOM, VEX, CRA, audit) are hidden while `comply` is off.
  { href: '/exports', label: 'Exports', icon: 'report', group: 'main', views: ['exports'], when: (s) => s.flags.comply === true },
  { href: '/settings', label: 'Settings', icon: 'settings', group: 'main', views: ['settings', 'notifications'] },
  { href: '/admin/flags', label: 'Admin', icon: 'flag', group: 'main', views: ['admin-flags', 'admin-insights'], when: isPlatformAdmin },
];

/** The operator pages, as tabs at the top of each (the menu has one "Admin" entry). */
export const ADMIN_PAGES: readonly { href: string; label: string; view: Route['view'] }[] = [
  { href: '/admin/flags', label: 'Flags', view: 'admin-flags' },
  { href: '/admin/insights', label: 'Insights', view: 'admin-insights' },
];

/** The items this session sees, per group. */
export function navFor(s: Session): Record<NavGroup, NavItem[]> {
  const out: Record<NavGroup, NavItem[]> = { main: [], settings: [], operator: [] };
  for (const n of NAV_ITEMS) if (!n.when || n.when(s)) out[n.group].push(n);
  return out;
}

/** The item a route belongs to (for aria-current), if any. */
export function navItemFor(view: Route['view']): NavItem | undefined {
  return NAV_ITEMS.find((n) => n.views.includes(view));
}

export const SIDEBAR_STORAGE_KEY = 'vc-sidebar';
/** Under this width the sidebar is a drawer (keep in sync with layout.css). */
export const DRAWER_MEDIA = '(max-width: 900px)';

export function readCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === 'collapsed';
  } catch {
    return false;
  }
}

export function writeCollapsed(collapsed: boolean): void {
  try {
    if (collapsed) window.localStorage.setItem(SIDEBAR_STORAGE_KEY, 'collapsed');
    else window.localStorage.removeItem(SIDEBAR_STORAGE_KEY);
  } catch {
    /* private mode or blocked storage: the choice holds for this page view */
  }
}

const isNarrow = (): boolean => {
  try {
    return typeof window.matchMedia === 'function' && window.matchMedia(DRAWER_MEDIA).matches;
  } catch {
    return false;
  }
};

export interface SidebarOptions {
  /** The app root: carries the `sidebar-collapsed` and `drawer-open` classes. */
  shell: HTMLElement;
  /** Workspace switcher (or the workspace name), placed under the logo. */
  switcher: HTMLElement | null;
  /** Sign out was chosen in the profile menu; `trigger` gets focus back if it fails. */
  onSignOut: (trigger: HTMLElement) => void;
}

export interface SidebarParts {
  sidebar: HTMLElement;
  /** The slim top bar shown under 900 px (menu button + logo). */
  mobileBar: HTMLElement;
  backdrop: HTMLElement;
  /** Marks the current page (aria-current) in the list and the menu. */
  setCurrent(view: Route['view']): void;
  /** Closes the drawer and the profile menu (after navigation). */
  closeOverlays(): void;
  /** A count on a menu entry ("Assigned to me": new assignments); 0 removes it. */
  setBadge(href: string, count: number): void;
  destroy(): void;
}

const brand = (extra?: string) =>
  h('a', { class: `brand${extra ? ` ${extra}` : ''}`, href: '/', 'aria-label': 'cvecatcher, Overview' }, h('span', { class: 'logo', 'aria-hidden': 'true' }), h('span', { class: 'brand-name', 'aria-hidden': 'true' }, 'cvecatcher'));

export function renderSidebar(session: Session, opts: SidebarOptions): SidebarParts {
  const groups = navFor(session);
  const sidebarId = uid('sidebar');
  const menuId = uid('profile-menu');
  const links: HTMLAnchorElement[] = [];
  const cleanups: (() => void)[] = [];

  // --- collapse (wide screens) -------------------------------------------------------------------------------------
  const collapseBtn = h('button', { type: 'button', class: 'icon-button sidebar-collapse', 'aria-controls': sidebarId });
  const paintCollapse = () => {
    const collapsed = opts.shell.classList.contains('sidebar-collapsed');
    collapseBtn.setAttribute('aria-expanded', String(!collapsed));
    collapseBtn.setAttribute('aria-label', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
    collapseBtn.setAttribute('data-tip', collapsed ? 'Expand sidebar' : 'Collapse sidebar');
    collapseBtn.replaceChildren(icon(collapsed ? 'expand' : 'collapse'));
  };
  opts.shell.classList.toggle('sidebar-collapsed', readCollapsed());
  paintCollapse();
  collapseBtn.addEventListener('click', () => {
    const collapsed = !opts.shell.classList.contains('sidebar-collapsed');
    opts.shell.classList.toggle('sidebar-collapsed', collapsed);
    writeCollapsed(collapsed);
    closeMenu(false);
    paintCollapse();
  });

  // --- main list ---------------------------------------------------------------------------------------------------
  const navLink = (n: NavItem) => {
    const a = h('a', { href: n.href, class: 'nav-item', 'data-views': n.views.join(' '), 'data-tip': n.label }, icon(n.icon), h('span', { class: 'nav-label' }, n.label));
    links.push(a);
    return a;
  };
  const nav = h('nav', { class: 'sidebar-nav', 'aria-label': 'Main' }, h('ul', null, groups.main.map((n) => h('li', null, navLink(n)))));

  // --- profile menu ------------------------------------------------------------------------------------------------
  const name = session.user ? session.user.displayName || session.user.email : session.tenantName || 'Account';
  const initial = (name.trim()[0] ?? '?').toUpperCase();
  const profileBtn = h(
    'button',
    { type: 'button', class: 'profile-button', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-controls': menuId, 'data-tip': name },
    h('span', { class: 'avatar', 'aria-hidden': 'true' }, initial),
    h('span', { class: 'profile-name' }, name),
    h('span', { class: 'visually-hidden' }, ', account menu'),
  );
  const menu = h('div', { class: 'profile-menu', id: menuId, role: 'menu', 'aria-label': 'Account', hidden: true });
  /** Menu items in screen order (filled once the menu is assembled). */
  let menuItems: HTMLElement[] = [];
  const item = <T extends HTMLElement>(el: T): T => {
    el.setAttribute('tabindex', '-1');
    return el;
  };
  const section = (label: string, items: NavItem[]) => {
    if (!items.length) return [];
    const head = h('div', { class: 'menu-heading', role: 'presentation' }, label);
    const group = h(
      'div',
      { role: 'group', 'aria-label': label },
      items.map((n) => {
        const a = item(h('a', { href: n.href, role: 'menuitem', class: 'menu-item', 'data-views': n.views.join(' ') }, icon(n.icon), h('span', null, n.label)));
        links.push(a);
        return a;
      }),
    );
    return [head, group];
  };
  const signOut = item(h('button', { type: 'button', role: 'menuitem', class: 'menu-item', 'data-sign-out': '' }, icon('sign-out'), h('span', null, 'Sign out')));
  signOut.addEventListener('click', () => {
    closeMenu(true);
    opts.onSignOut(profileBtn);
  });
  menu.append(
    h('div', { class: 'menu-account', role: 'presentation' }, h('span', { class: 'menu-account-name' }, name), session.user && session.user.displayName && session.user.email ? h('span', { class: 'menu-account-sub' }, session.user.email) : null),
    ...section('Workspace settings', groups.settings),
    ...section('Platform operator', groups.operator),
    h('div', { class: 'menu-separator', role: 'separator' }),
    signOut,
  );
  menuItems = [...menu.querySelectorAll<HTMLElement>('[role="menuitem"], [role="menuitemradio"]')];

  const openMenu = (focusLast = false) => {
    menu.hidden = false;
    profileBtn.setAttribute('aria-expanded', 'true');
    (focusLast ? menuItems[menuItems.length - 1] : menuItems[0])?.focus();
  };
  const closeMenu = (returnFocus: boolean) => {
    if (menu.hidden) return;
    menu.hidden = true;
    profileBtn.setAttribute('aria-expanded', 'false');
    if (returnFocus) profileBtn.focus();
  };
  profileBtn.addEventListener('click', () => (menu.hidden ? openMenu() : closeMenu(false)));
  profileBtn.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      openMenu(e.key === 'ArrowUp');
    }
  });
  menu.addEventListener('keydown', (e) => {
    const i = menuItems.indexOf(document.activeElement as HTMLElement);
    const move = (to: number) => {
      e.preventDefault();
      menuItems[(to + menuItems.length) % menuItems.length]?.focus();
    };
    switch (e.key) {
      case 'ArrowDown':
        return move(i + 1);
      case 'ArrowUp':
        return move(i < 0 ? menuItems.length - 1 : i - 1);
      case 'Home':
        return move(0);
      case 'End':
        return move(menuItems.length - 1);
      case 'Escape':
        e.preventDefault();
        e.stopPropagation();
        return closeMenu(true);
      case 'Tab':
        return closeMenu(false);
      default:
        if (e.key.length === 1 && /\S/.test(e.key)) {
          // Type-ahead: the next item starting with that letter.
          const k = e.key.toLowerCase();
          for (let j = 1; j <= menuItems.length; j++) {
            const c = menuItems[(i + j + menuItems.length) % menuItems.length]!;
            if ((c.textContent ?? '').trim().toLowerCase().startsWith(k)) return move(menuItems.indexOf(c));
          }
        }
        return;
    }
  });
  // Space activates a link menu item like Enter (buttons do it natively).
  menu.addEventListener('keydown', (e) => {
    if (e.key === ' ' && document.activeElement instanceof HTMLAnchorElement && menu.contains(document.activeElement)) {
      e.preventDefault();
      document.activeElement.click();
    }
  });
  const onDocPointer = (e: Event) => {
    const t = e.target as Node | null;
    if (!menu.hidden && t && !menu.contains(t) && !profileBtn.contains(t)) closeMenu(false);
  };
  document.addEventListener('mousedown', onDocPointer);
  document.addEventListener('touchstart', onDocPointer);
  cleanups.push(() => {
    document.removeEventListener('mousedown', onDocPointer);
    document.removeEventListener('touchstart', onDocPointer);
  });

  // --- drawer (narrow screens) -------------------------------------------------------------------------------------
  const menuButton = h('button', { type: 'button', class: 'icon-button menu-button', 'aria-controls': sidebarId, 'aria-expanded': 'false', 'aria-label': 'Open navigation' }, icon('menu'));
  const closeDrawerBtn = h('button', { type: 'button', class: 'icon-button drawer-close', 'aria-label': 'Close navigation' }, icon('close'));
  const backdrop = h('div', { class: 'sidebar-backdrop', 'aria-hidden': 'true' });
  const openDrawer = () => {
    opts.shell.classList.add('drawer-open');
    menuButton.setAttribute('aria-expanded', 'true');
    (sidebar.querySelector<HTMLElement>('.nav-item[aria-current="page"]') ?? links[0] ?? closeDrawerBtn).focus();
  };
  const closeDrawer = (returnFocus: boolean) => {
    if (!opts.shell.classList.contains('drawer-open')) return;
    opts.shell.classList.remove('drawer-open');
    menuButton.setAttribute('aria-expanded', 'false');
    if (returnFocus) menuButton.focus();
  };
  menuButton.addEventListener('click', () => (opts.shell.classList.contains('drawer-open') ? closeDrawer(true) : openDrawer()));
  closeDrawerBtn.addEventListener('click', () => closeDrawer(true));
  backdrop.addEventListener('click', () => closeDrawer(true));

  const sidebar = h(
    'aside',
    { class: 'sidebar', id: sidebarId, 'aria-label': 'Sidebar' },
    h('div', { class: 'sidebar-top' }, brand(), collapseBtn, closeDrawerBtn),
    opts.switcher ? h('div', { class: 'sidebar-switcher' }, opts.switcher) : null,
    nav,
    h('div', { class: 'sidebar-bottom' }, menu, profileBtn),
  );
  sidebar.addEventListener('keydown', (e) => {
    // Esc closes the menu first (handled above, propagation stopped), then the drawer.
    if (e.key === 'Escape' && opts.shell.classList.contains('drawer-open')) {
      e.preventDefault();
      closeDrawer(true);
    }
  });
  // Leaving the drawer width (rotation, resize) never leaves the page covered.
  const mq = typeof window.matchMedia === 'function' ? window.matchMedia(DRAWER_MEDIA) : undefined;
  const onMq = () => {
    if (!isNarrow()) closeDrawer(false);
  };
  mq?.addEventListener?.('change', onMq);
  cleanups.push(() => mq?.removeEventListener?.('change', onMq));

  // QA N4: the slim phone bar is a landmark (header), so the logo is not outside every landmark.
  const mobileBar = h('header', { class: 'mobile-bar' }, menuButton, brand('mobile-brand'));

  return {
    sidebar,
    mobileBar,
    backdrop,
    setCurrent(view) {
      for (const a of links) {
        if ((a.dataset['views'] ?? '').split(' ').includes(view)) a.setAttribute('aria-current', 'page');
        else a.removeAttribute('aria-current');
      }
      // A page that lives in the profile menu marks the profile button, so the sidebar still shows where you are.
      const inMenu = links.some((a) => a.getAttribute('aria-current') === 'page' && menu.contains(a));
      profileBtn.classList.toggle('has-current', inMenu);
    },
    closeOverlays() {
      closeMenu(false);
      closeDrawer(false);
    },
    setBadge(href, count) {
      const a = links.find((l) => l.getAttribute('href') === href && nav.contains(l));
      if (!a) return;
      a.querySelector('.nav-badge')?.remove();
      const label = NAV_ITEMS.find((n) => n.href === href)?.label ?? '';
      if (count > 0) {
        const text = count > 99 ? '99+' : String(count);
        a.append(h('span', { class: 'nav-badge', 'aria-hidden': 'true' }, text));
        a.setAttribute('aria-label', `${label}, ${count} new`);
        a.setAttribute('data-tip', `${label} (${text} new)`);
      } else {
        a.removeAttribute('aria-label');
        a.setAttribute('data-tip', label);
      }
    },
    destroy() {
      for (const c of cleanups) c();
      opts.shell.classList.remove('drawer-open');
    },
  };
}
