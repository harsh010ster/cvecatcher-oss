import { describe, expect, it } from 'vitest';
import { legacyHashPath, parseRoute, redirectFor, safeAppPath } from '../src/client/router.js';

describe('router', () => {
  it('parses every route of the app', () => {
    expect(parseRoute('/')).toEqual({ view: 'report' });
    expect(parseRoute('/findings/')).toEqual({ view: 'findings', query: '' });
    expect(parseRoute('/findings?upgrade=npm%7Clodash%7C4.17.21')).toEqual({ view: 'findings', query: '?upgrade=npm%7Clodash%7C4.17.21' });
    expect(parseRoute('/findings/finding%3At%7Ca')).toEqual({ view: 'finding', id: 'finding:t|a' });
    expect(parseRoute('/sign-in?error=link_invalid&returnTo=%2Frepos')).toEqual({ view: 'sign-in', error: 'link_invalid', returnTo: '/repos' });
    expect(parseRoute('/sign-in/email?token=abc')).toEqual({ view: 'magic-link', token: 'abc' });
    expect(parseRoute('/sign-in/email')).toEqual({ view: 'magic-link' });
    expect(parseRoute('/invite/i-1?token=t')).toEqual({ view: 'invite', id: 'i-1', token: 't' });
    expect(parseRoute('/connect/callback?state=s&code=c')).toEqual({ view: 'connect-callback', params: { state: 's', code: 'c' } });
    expect(parseRoute('/repos')).toEqual({ view: 'repos' });
    expect(parseRoute('/repos/add')).toEqual({ view: 'add-repo' });
    expect(parseRoute('/repos/add?url=https%3A%2F%2Fgithub.com%2Fa%2Fb')).toEqual({ view: 'add-repo', url: 'https://github.com/a/b' });
    expect(parseRoute('/repos/repo-1')).toEqual({ view: 'repo-report', repo: 'repo-1', query: '' });
    expect(parseRoute('/repos/repo-1/settings')).toEqual({ view: 'repo-settings', repo: 'repo-1' });
    expect(parseRoute('/settings')).toEqual({ view: 'settings' });
    expect(parseRoute('/members')).toEqual({ view: 'members' });
    expect(parseRoute('/settings/members')).toEqual({ view: 'members' });
    // The saved scan reports.
    expect(parseRoute('/reports')).toEqual({ view: 'scan-reports' });
    expect(parseRoute('/reports?repo=repo-1')).toEqual({ view: 'scan-reports', repo: 'repo-1' });
    expect(parseRoute('/reports/rpt_abc')).toEqual({ view: 'scan-report', id: 'rpt_abc' });
    expect(parseRoute('/reports/audit?repo=repo-1')).toEqual({ view: 'audit', repo: 'repo-1' });
    expect(parseRoute('/billing')).toEqual({ view: 'not-found' });
    expect(parseRoute('/settings/notifications')).toEqual({ view: 'notifications' });
    expect(parseRoute('/unlock/watch')).toEqual({ view: 'not-found' });
    expect(parseRoute('/nope')).toEqual({ view: 'not-found' });
  });

  it('maps the old hash routes onto paths', () => {
    expect(legacyHashPath('#/findings')).toBe('/');
    expect(legacyHashPath('#/gaps')).toBe('/');
    expect(legacyHashPath('#/teams')).toBe('/settings');
    expect(legacyHashPath('#main')).toBeUndefined();
    expect(legacyHashPath('')).toBeUndefined();
  });

  it('old addresses redirect to where those pages live now', () => {
    // /reports is the list of saved scan reports again: no redirect.
    expect(redirectFor('/reports')).toBeUndefined();
    expect(redirectFor('/reports?repo=repo-1')).toBeUndefined();
    expect(redirectFor('/dashboard')).toBe('/');
    expect(redirectFor('/onboarding')).toBe('/repos/add');
    expect(redirectFor('/onboarding?step=repos&connection=c1')).toBe('/repos/add');
    expect(redirectFor('/add-repo?url=https%3A%2F%2Fgithub.com%2Fa%2Fb&x=1')).toBe('/repos/add?url=https%3A%2F%2Fgithub.com%2Fa%2Fb');
    expect(redirectFor('/add-repo')).toBe('/repos/add');
    expect(redirectFor('/connections')).toBe('/settings');
    expect(redirectFor('/account')).toBe('/settings');
    expect(redirectFor('/admin')).toBe('/admin/flags');
    for (const p of ['/', '/repos', '/repos/add', '/settings', '/settings/notifications', '/reports/audit', '/admin/flags']) expect(redirectFor(p), p).toBeUndefined();
  });

  it('only returns to paths of this app', () => {
    expect(safeAppPath('/repos')).toBe('/repos');
    expect(safeAppPath('//evil.example/x')).toBe('/');
    expect(safeAppPath('/\\evil.example')).toBe('/');
    expect(safeAppPath('https://evil.example')).toBe('/');
    expect(safeAppPath('/v1/auth/logout')).toBe('/');
    expect(safeAppPath(undefined, '/onboarding')).toBe('/onboarding');
  });
});
