/**
 * Path routes (History API). The api redirects the browser to real paths (/sign-in?error=, /onboarding,
 * /invite/<id>?token=, the connect callback), and the web server answers every extension-less path with
 * index.html, so the app routes on `location.pathname + location.search`.
 */

export type Route =
  | { view: 'report' }
  | { view: 'audit'; repo?: string }
  | { view: 'scan-reports'; repo?: string }
  | { view: 'scan-report'; id: string }
  | { view: 'exports' }
  | { view: 'findings'; query: string }
  /** "Assigned to me" (the Findings page, filtered to me and my teams). */
  | { view: 'assigned' }
  | { view: 'finding'; id: string }
  | { view: 'sign-in'; error?: string; returnTo?: string }
  | { view: 'magic-link'; token?: string }
  | { view: 'invite'; id: string; token?: string }
  | { view: 'connect-callback'; params: Record<string, string> }
  | { view: 'add-repo'; url?: string }
  | { view: 'repos' }
  | { view: 'repo-report'; repo: string; query: string }
  | { view: 'repo-settings'; repo: string }
  | { view: 'settings' }
  | { view: 'members' }
  | { view: 'notifications' }
  | { view: 'admin-flags' }
  | { view: 'admin-insights' }
  | { view: 'not-found' };

/** Views anyone can open without a session. */
export const PUBLIC_VIEWS: ReadonlySet<Route['view']> = new Set(['sign-in', 'magic-link', 'invite']);

/** Old hash routes (WP-26 dashboard) map onto paths, so bookmarks keep working. */
export function legacyHashPath(hash: string): string | undefined {
  const h = hash.replace(/^#/, '');
  if (!h.startsWith('/')) return undefined;
  if (h === '/' || h === '/findings' || h === '/gaps') return '/';
  if (h === '/teams') return '/settings';
  return undefined;
}

/**
 * Old addresses keep working. The short menu has three pages (Report, Repositories, Settings): the Dashboard
 * merged into the Report (QA S8), the onboarding wizard and /add-repo became /repos/add, Connections and Members live
 * in Settings. Returns where an old path now lives (with its useful query), or undefined.
 */
export function redirectFor(pathAndQuery: string): string | undefined {
  const u = new URL(pathAndQuery || '/', 'http://app.invalid');
  const path = u.pathname.replace(/\/+$/, '') || '/';
  const q = u.searchParams;
  if (path === '/dashboard') return '/';
  if (path === '/onboarding') return '/repos/add';
  if (path === '/add-repo') {
    const keep = new URLSearchParams();
    if (q.get('url')) keep.set('url', q.get('url')!);
    const qs = keep.toString();
    return `/repos/add${qs ? `?${qs}` : ''}`;
  }
  if (path === '/connections' || path === '/account' || path === '/settings/account') return '/settings';
  if (path === '/settings/data') return '/settings#your-data';
  if (path === '/admin') return '/admin/flags';
  return undefined;
}

export function parseRoute(pathAndQuery: string): Route {
  const u = new URL(pathAndQuery || '/', 'http://app.invalid');
  const path = u.pathname.replace(/\/+$/, '') || '/';
  const q = u.searchParams;
  const opt = (k: string) => q.get(k) || undefined;
  if (path === '/') return { view: 'report' };
  if (path === '/findings') return { view: 'findings', query: u.search };
  if (path === '/assigned') return { view: 'assigned' };
  if (path === '/exports') return { view: 'exports' };
  if (path === '/reports/audit') return opt('repo') ? { view: 'audit', repo: opt('repo')! } : { view: 'audit' };
  // The saved report of every scan (newest first, ?repo= one repository), and one report.
  if (path === '/reports') return opt('repo') ? { view: 'scan-reports', repo: opt('repo')! } : { view: 'scan-reports' };
  let m = /^\/reports\/([^/]+)$/.exec(path);
  if (m) return { view: 'scan-report', id: decodeURIComponent(m[1]!) };
  m = /^\/findings\/(.+)$/.exec(path);
  if (m) return { view: 'finding', id: decodeURIComponent(m[1]!) };
  if (path === '/sign-in') {
    const r: Route = { view: 'sign-in' };
    if (opt('error')) r.error = opt('error')!;
    if (opt('returnTo')) r.returnTo = opt('returnTo')!;
    return r;
  }
  if (path === '/sign-in/email') return opt('token') ? { view: 'magic-link', token: opt('token')! } : { view: 'magic-link' };
  m = /^\/invite\/([^/]+)$/.exec(path);
  if (m) return opt('token') ? { view: 'invite', id: decodeURIComponent(m[1]!), token: opt('token')! } : { view: 'invite', id: decodeURIComponent(m[1]!) };
  if (path === '/repos/add') {
    const r: Route = { view: 'add-repo' };
    if (opt('url')) r.url = opt('url')!;
    return r;
  }
  if (path === '/connect/callback') return { view: 'connect-callback', params: Object.fromEntries(q.entries()) };
  if (path === '/repos') return { view: 'repos' };
  m = /^\/repos\/([^/]+)\/settings$/.exec(path);
  if (m) return { view: 'repo-settings', repo: decodeURIComponent(m[1]!) };
  m = /^\/repos\/([^/]+)$/.exec(path);
  if (m) return { view: 'repo-report', repo: decodeURIComponent(m[1]!), query: u.search };
  if (path === '/settings') return { view: 'settings' };
  // People (members and teams); the old Members addresses keep working.
  if (path === '/people' || path === '/members' || path === '/settings/members' || path === '/settings/people') return { view: 'members' };
  if (path === '/settings/notifications') return { view: 'notifications' };
  if (path === '/admin/flags') return { view: 'admin-flags' };
  if (path === '/admin/insights') return { view: 'admin-insights' };
  return { view: 'not-found' };
}

/** A path inside this app for a returnTo parameter: same origin, absolute path, never `//host`. */
export function safeAppPath(p: string | undefined, fallback = '/'): string {
  if (!p || !p.startsWith('/') || p.startsWith('//') || p.startsWith('/\\') || p.startsWith('/v1/')) return fallback;
  return p;
}

export const TITLES: Record<Route['view'], string> = {
  report: 'Overview',
  audit: 'Audit export',
  'scan-reports': 'Reports',
  'scan-report': 'Scan report',
  exports: 'Exports',
  findings: 'Findings',
  assigned: 'Assigned to me',
  finding: 'Finding',
  'sign-in': 'Sign in',
  'magic-link': 'Finish signing in',
  invite: 'Invite',
  'connect-callback': 'Connecting',
  'add-repo': 'Add repositories',
  repos: 'Repositories',
  'repo-report': 'Repository report',
  'repo-settings': 'Repository details',
  settings: 'Settings',
  members: 'People',
  notifications: 'Team notifications',
  'admin-flags': 'Feature flags',
  'admin-insights': 'Insights',
  'not-found': 'Not found',
};
