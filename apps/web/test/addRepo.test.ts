// @vitest-environment happy-dom
/**
 * WP-140 `/repos/add`, the one screen to add repositories: no installation yet (one button), an installation with its
 * repositories (Add / Added, search when there are many), "or paste a public GitHub link", the installation's limits inline,
 * and the GitHub install that comes back while the person is signed out (kept through sign-in).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MockApiClient, type MockApiOptions } from '../src/api/mock.js';
import { ApiError, type ApiClient, type RemoteRepo } from '../src/api/types.js';
import { mountApp, type MountedApp, type MountOptions } from '../src/client/app.js';
import { ADD_REPO_PATH, SEARCH_FROM } from '../src/client/views/addRepo.js';
import { CALLBACK_STASH_KEY, CALLBACK_STASH_MS, callbackParams, stashCallback, takeCallback } from '../src/client/views/connect.js';
import { ALL_FLAGS_OFF } from './flag-sets.js';

const T0 = Date.parse('2026-12-03T09:00:00.000Z');
let root: HTMLElement;
let app: MountedApp | undefined;
let clock: number;
let timers: (() => void)[];
let redirects: string[];

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
  clock = T0;
  timers = [];
  redirects = [];
  try {
    window.sessionStorage.clear();
  } catch {
    /* ignore */
  }
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  vi.restoreAllMocks();
  document.body.replaceChildren();
});

const mock = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect'], now: () => clock, scanMs: 60_000, ...o });
async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
}
async function start(api: ApiClient, path: string, extra: Partial<MountOptions> = {}): Promise<MountedApp> {
  app = mountApp(root, api, { path, history: false, listen: false, now: () => clock, pollMs: 3000, setTimeout: (fn) => timers.push(fn), redirect: (u) => redirects.push(u), ...extra });
  await app.ready;
  await settle();
  return app;
}
const all = (sel: string) => [...document.querySelectorAll<HTMLElement>(sel)];
const text = (sel = 'main') => document.querySelector(sel)?.textContent ?? '';
const byLabel = (name: string) => all('button').find((b) => (b.getAttribute('aria-label') ?? b.textContent!.trim()) === name) as HTMLButtonElement | undefined;
async function click(el: HTMLElement | undefined): Promise<void> {
  if (!el) throw new Error('nothing to click');
  el.click();
  await settle();
}
async function paste(url: string): Promise<void> {
  const form = document.querySelector<HTMLFormElement>('.paste-form')!;
  form.querySelector<HTMLInputElement>('input')!.value = url;
  form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
  await settle();
}
/** A mock whose workspace already has a GitHub App installation (installed from github.com, no state). */
async function installed(o: MockApiOptions = {}): Promise<MockApiClient> {
  const api = mock({ world: 'new', ...o });
  await api.finishConnection({ installationId: '1001', code: 'c0de' });
  api.calls.length = 0;
  return api;
}

describe('no installation yet', () => {
  it('one button, "Give read access to your repositories", with one sentence on what read access means', async () => {
    const api = mock({ world: 'new', gitHosts: { github: true } });
    await start(api, ADD_REPO_PATH);
    expect(text('h1')).toBe('Add repositories');
    expect(all('main .button.primary').map((b) => b.textContent)).toEqual(['Give read access to your repositories']);
    expect(text('.access-note')).toBe('Read-only: we read your dependency files and CODEOWNERS, and cannot change your repositories.');
    expect(text('.paste-form label')).toBe('Or paste a public GitHub link');
    await click(byLabel('Give read access to your repositories'));
    expect(api.calls).toContain('startConnection github');
    expect(redirects).toHaveLength(1);
    expect(redirects[0]).toMatch(/^\/connect\/callback\?installation_id=\d+&setup_action=install&state=/);
  });

  it('the empty Report points here with one button', async () => {
    await start(mock({ world: 'new' }), '/');
    const a = all('main a.button');
    expect(a.map((x) => x.getAttribute('href'))).toEqual([ADD_REPO_PATH]);
  });
});

describe('an installation with repositories', () => {
  it('lists every repository it reaches: Add -> Added, and the first scan shows below', async () => {
    const api = await installed();
    await start(api, ADD_REPO_PATH);
    expect(all('.add-row .repo-name').map((x) => x.textContent)).toEqual([
      'acme/data-pipeline', 'acme/docs', 'acme/internal-tools', 'acme/legacy-reports', 'acme/old-site', 'acme/orders', 'acme/payments', 'acme/web',
    ]);
    expect(all('.add-row').find((r) => r.textContent!.includes('acme/old-site'))!.textContent).toContain('Archived');
    expect(document.querySelector('.add-progress')!.hasAttribute('hidden')).toBe(true);
    await click(byLabel('Add acme/web'));
    expect(api.calls).toContain('addRepos 1');
    const row = all('.add-row').find((r) => r.textContent!.includes('acme/web'))!;
    expect(row.classList.contains('is-added')).toBe(true);
    expect(row.textContent).toContain('✓ Added');
    expect(byLabel('Add acme/web')).toBeUndefined();
    expect(document.querySelector('.add-progress')!.hasAttribute('hidden')).toBe(false);
    expect(all('.scan-card .repo-name').map((x) => x.textContent)).toEqual(['acme/web']);
    expect(text('.toast')).toBe('acme/web was added. Its first scan is running.');
  });

  it('repositories already in the workspace show "Added"', async () => {
    const api = await installed();
    await api.addRepos([{ connectionId: (await api.listConnections())[0]!.id, fullName: 'acme/orders', environment: 'prod', internetFacing: false }]);
    await start(api, ADD_REPO_PATH);
    expect(all('.add-row.is-added .repo-name').map((x) => x.textContent)).toEqual(['acme/orders']);
  });

  it(`search appears when there are more than ${SEARCH_FROM} repositories`, async () => {
    const api = await installed();
    expect((await api.listRemoteRepos((await api.listConnections())[0]!.id)).items).toHaveLength(SEARCH_FROM);
    await start(api, ADD_REPO_PATH);
    expect(document.querySelector('#remote-search')).toBeNull();
    app!.destroy();
    const many: RemoteRepo[] = Array.from({ length: 30 }, (_, i) => ({ provider: 'github', fullName: `acme/svc-${String(i).padStart(2, '0')}`, defaultBranch: 'main', private: true, archived: false, webUrl: 'https://example.invalid', alreadyAdded: false, targetId: null }));
    vi.spyOn(api, 'listRemoteRepos').mockResolvedValue({ items: many, nextCursor: null });
    await start(api, ADD_REPO_PATH);
    const q = document.querySelector<HTMLInputElement>('#remote-search')!;
    expect(all('.add-row')).toHaveLength(30);
    q.value = 'svc-1';
    q.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
    expect(all('.add-row').map((r) => r.querySelector('.repo-name')!.textContent)).toEqual(Array.from({ length: 10 }, (_, i) => `acme/svc-1${i}`));
    expect(text('[role="status"].muted')).toBe('10 repositories match.');
    q.value = 'nothing-like-this';
    q.dispatchEvent(new Event('input', { bubbles: true }));
    await settle();
    expect(text('.add-list')).toBe('No repository matches your search.');
  });

  it('"Give access to more repositories" opens GitHub in a new tab and reloads the list when the person comes back', async () => {
    const api = await installed({ gitHosts: { github: true } });
    const tabs: string[] = [];
    await start(api, ADD_REPO_PATH, { openTab: () => ({ go: (u) => void tabs.push(u), close: () => undefined }) });
    expect(text('.more-access')).toContain('switch back to this tab and press Add next to the repository to start its first scan');
    await click(byLabel('Give access to more repositories'));
    expect(redirects).toHaveLength(0);
    expect(tabs).toHaveLength(1);
    expect(text('.more-access')).toContain('GitHub opened in a new tab');
    expect(text('.more-access')).toContain('not scanned until you press Add');
    const before = api.calls.filter((c) => c.startsWith('listRemoteRepos')).length;
    window.dispatchEvent(new Event('focus'));
    await settle();
    expect(api.calls.filter((c) => c.startsWith('listRemoteRepos')).length).toBeGreaterThan(before);
    expect(text()).not.toContain('GitHub opened in a new tab');
  });

  it('a browser that refuses the new tab goes to GitHub in this tab', async () => {
    const api = await installed({ gitHosts: { github: true } });
    await start(api, ADD_REPO_PATH, { openTab: () => null });
    await click(byLabel('Give access to more repositories'));
    expect(redirects).toHaveLength(1);
  });
});

describe('or paste a public GitHub link', () => {
  it('is added without the host-generic flag, like the real API', async () => {
    const api = mock({ world: 'new', flags: { 'host-generic': false } });
    await start(api, ADD_REPO_PATH);
    await paste('https://github.com/expressjs/express');
    expect(api.calls).toContain('addRepoByUrl');
    expect(all('.scan-card .repo-name').map((x) => x.textContent)).toEqual(['expressjs/express']);
    expect((document.querySelector<HTMLInputElement>('.paste-form input')!).value).toBe('');
  });

  it('a bad link is explained and nothing is called; a repository already here says so with its report', async () => {
    const api = mock({ world: 'new' });
    await api.addRepoByUrl({ gitUrl: 'https://github.com/acme/shop' });
    api.calls.length = 0;
    await start(api, ADD_REPO_PATH);
    await paste('not a link at all');
    expect(text('.paste-errors [role="alert"]')).not.toBe('');
    expect(text('.paste-errors')).toContain('Paste a link like https://github.com/owner/repo.');
    await paste('https://github.com/acme/shop');
    expect(text('.paste-errors')).toContain('acme/shop is already in this workspace.');
    expect(document.querySelector('.paste-errors a')!.getAttribute('href')).toBe('/repos/repo-url-acme-shop');
    expect(api.calls).not.toContain('addRepoByUrl');
  });

  it('another Git host is not offered while its flag is off (launch flags)', async () => {
    const api = mock({ world: 'new', flags: ALL_FLAGS_OFF });
    await start(api, ADD_REPO_PATH);
    await paste('https://gitlab.com/acme/web');
    expect(api.calls).not.toContain('addRepoByUrl');
    expect(text('.paste-errors [role="alert"]')).not.toBe('');
  });
});

describe('limits', () => {
  it('limit_reached shows its plain message inline', async () => {
    const api = await installed({ limits: { privateRepos: 1 } });
    await start(api, ADD_REPO_PATH);
    await click(byLabel('Add acme/orders'));
    await click(byLabel('Add acme/payments'));
    expect(text('[role="alert"]')).toContain('1 private repository');
    expect(text('main')).not.toMatch(/\bplan\b|billing|limit_reached|409/i);
  });

  it('an error from the API in plain words, never a raw status', async () => {
    const api = await installed();
    vi.spyOn(api, 'addRepos').mockRejectedValue(new ApiError(502, 'upstream 502', 'provider_error'));
    await start(api, ADD_REPO_PATH);
    await click(byLabel('Add acme/web'));
    expect(text('[role="alert"]')).not.toMatch(/502|provider_error/);
  });
});

describe('connect callback kept through sign-in', () => {
  it('stash and take: only the callback keys, once, for 30 minutes', () => {
    const store = new Map<string, string>();
    const storage = { setItem: (k: string, v: string) => void store.set(k, v), getItem: (k: string) => store.get(k) ?? null, removeItem: (k: string) => void store.delete(k) };
    expect(callbackParams({ installation_id: '9', setup_action: 'install', code: 'c', state: 's', utm: 'x', other: 'y' })).toEqual({ installation_id: '9', setup_action: 'install', state: 's', code: 'c' });
    stashCallback({ installation_id: '9', setup_action: 'install', code: 'c', evil: 'x' }, T0, storage);
    expect(JSON.parse(store.get(CALLBACK_STASH_KEY)!)).toEqual({ at: T0, params: { installation_id: '9', setup_action: 'install', code: 'c' } });
    expect(takeCallback(T0 + 60_000, storage)).toEqual({ installation_id: '9', setup_action: 'install', code: 'c' });
    expect(takeCallback(T0 + 60_000, storage)).toBeNull(); // once
    stashCallback({ installation_id: '9', code: 'c' }, T0, storage);
    expect(takeCallback(T0 + CALLBACK_STASH_MS + 1, storage)).toBeNull(); // too old
    expect(store.has(CALLBACK_STASH_KEY)).toBe(false);
    stashCallback({ nothing: 'useful' }, T0, storage);
    expect(store.has(CALLBACK_STASH_KEY)).toBe(false);
    store.set(CALLBACK_STASH_KEY, '{broken');
    expect(takeCallback(T0, storage)).toBeNull();
  });

  it('signed out on the way back from GitHub: sign-in returns to /connect/callback without the code in the link, then the installation is linked', async () => {
    const api = mock({ world: 'new', signedIn: false });
    const back = '/connect/callback?installation_id=4242&setup_action=install&code=gh-c0de';
    await start(api, back);
    expect(app!.path).toBe(`/sign-in?returnTo=${encodeURIComponent('/connect/callback')}`);
    expect(window.sessionStorage.getItem(CALLBACK_STASH_KEY)).toContain('4242');
    // GitHub sign-in happens on the API; the browser comes back to the returnTo.
    api.completeSignIn();
    app!.destroy();
    clock += 60_000;
    await start(api, '/connect/callback');
    expect(api.calls).toContain('finishConnection');
    expect((await api.listConnections()).map((c) => c.account)).toEqual(['4242']);
    expect(app!.path).toBe(ADD_REPO_PATH);
    expect(text('.toast')).toBe('GitHub is connected. Pick the repositories to add.');
    expect(window.sessionStorage.getItem(CALLBACK_STASH_KEY)).toBeNull();
    expect(all('.add-row').length).toBeGreaterThan(0);
  });

  it('a fresh callback in the address bar wins over an older kept one, and clears it', async () => {
    stashCallback({ installation_id: '1', code: 'old' }, T0);
    const api = mock({ world: 'new' });
    await start(api, '/connect/callback?installation_id=2&code=new');
    expect((await api.listConnections()).map((c) => c.account)).toEqual(['2']);
    expect(window.sessionStorage.getItem(CALLBACK_STASH_KEY)).toBeNull();
  });

  it('GitHub\'s sign-in page found no installation: on to installing the App (https only)', async () => {
    const api = mock({ world: 'new' });
    const install = 'https://github.com/apps/cvecatcher/installations/new?state=s2';
    vi.spyOn(api, 'finishConnection').mockRejectedValueOnce(new ApiError(400, 'not installed', 'host_rejected', { reason: 'no_installation', installUrl: install }));
    await start(api, '/connect/callback?state=s1&code=c');
    expect(redirects).toEqual([install]);
    vi.spyOn(api, 'finishConnection').mockRejectedValueOnce(new ApiError(400, 'not installed', 'host_rejected', { reason: 'no_installation', installUrl: 'javascript:alert(1)' }));
    await app!.show('/connect/callback?state=s3&code=c');
    await settle();
    expect(redirects).toEqual([install]);
    expect(text('h1')).toBe('The connection did not complete');
  });

  it('GitHub sent only installation_id (redirect on update, no install-time sign-in): on to GitHub\'s sign-in page (https only)', async () => {
    const api = mock({ world: 'new' });
    const authorize = 'https://github.com/login/oauth/authorize?client_id=Iv1&state=s2';
    const spy = vi.spyOn(api, 'finishConnection').mockRejectedValueOnce(new ApiError(400, 'confirm', 'host_rejected', { reason: 'confirm_identity', authorizeUrl: authorize }));
    await start(api, '/connect/callback?installation_id=9&setup_action=update');
    expect(spy).toHaveBeenCalledWith({ installationId: '9' });
    expect(redirects).toEqual([authorize]);
    vi.spyOn(api, 'finishConnection').mockRejectedValueOnce(new ApiError(400, 'confirm', 'host_rejected', { reason: 'confirm_identity', authorizeUrl: 'javascript:alert(1)' }));
    await app!.show('/connect/callback?installation_id=9&setup_action=update');
    await settle();
    expect(redirects).toEqual([authorize]);
    expect(text('h1')).toBe('The connection did not complete');
  });

  it('an installation that belongs to another workspace says so, and what to do', async () => {
    const api = mock({ world: 'new' });
    vi.spyOn(api, 'finishConnection').mockRejectedValueOnce(new ApiError(409, 'elsewhere', 'connection_exists', { reason: 'other_workspace' }));
    await start(api, '/connect/callback?state=s1&code=c');
    expect(text('h1')).toBe('The connection did not complete');
    expect(text()).toContain('already connected to another cvecatcher workspace');
    expect(text()).toContain('Switch to that workspace');
  });

  it('an approval request (organisation owner must approve) waits; nothing kept or linked', async () => {
    const api = mock({ world: 'new' });
    await start(api, '/connect/callback?setup_action=request');
    expect(text('h1')).toBe('Waiting for approval');
    expect(api.calls).not.toContain('finishConnection');
  });
});

describe('connect another Git host', () => {
  const field = (id: string) => document.getElementById(id) as HTMLInputElement;
  const connect = async (o: { provider: string; server?: string; token: string }) => {
    field('connect-host').value = o.provider;
    field('connect-server').value = o.server ?? '';
    field('connect-token').value = o.token;
    document.querySelector('.connect-host-form')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
  };

  it('a token connects a self-managed GitLab; its repositories are listed and can be added', async () => {
    const api = mock({ world: 'new' });
    const start_ = vi.spyOn(api, 'startConnection');
    await start(api, ADD_REPO_PATH);
    await connect({ provider: 'gitlab', server: 'https://gitlab.acme.example/', token: ' glpat-123456789 ' });
    expect(start_).toHaveBeenCalledWith({ provider: 'gitlab', auth: 'token', token: 'glpat-123456789', host: 'https://gitlab.acme.example' });
    expect(all('.remote-repos h2').map((x) => x.textContent)).toEqual(['Your GitLab (gitlab.acme.example) repositories']);
    const add = all('.remote-repos .add-row button')[0]!;
    await click(add);
    expect(api.calls).toContain('addRepos 1');
    expect(document.body.innerHTML).not.toContain('glpat-123456789');
  });

  it('an empty token sends nothing; a refused one is explained', async () => {
    const api = mock({ world: 'new' });
    await start(api, ADD_REPO_PATH);
    await connect({ provider: 'gitlab', token: '' });
    expect(api.calls).not.toContain('startConnection gitlab');
    vi.spyOn(api, 'startConnection').mockRejectedValue(new ApiError(400, 'dev text', 'host_rejected'));
    await connect({ provider: 'gitlab', token: 'glpat-wrong-one' });
    expect(text('.connect-host [role="alert"]')).not.toBe('');
    expect(text('.connect-host')).not.toContain('dev text');
  });

  it('offers only the hosts that are switched on, and nothing when none is', async () => {
    await start(mock({ world: 'new', flags: { ...ALL_FLAGS_OFF, 'host-gitea': true } }), ADD_REPO_PATH);
    expect(all('#connect-host option').map((x) => x.textContent)).toEqual(['Gitea']);
    expect(text('.connect-host summary')).toBe('Connect Gitea');
    app!.destroy();
    root = document.createElement('div');
    document.body.replaceChildren(root);
    await start(mock({ world: 'new', flags: ALL_FLAGS_OFF }), ADD_REPO_PATH);
    expect(document.querySelector('.connect-host')).toBeNull();
  });
});
