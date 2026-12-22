/**
 * /connect/callback: where GitHub (installation_id, setup_action, code, state) or an OAuth host (code, state) sends the
 * browser back after the person gave access. POSTs them to /v1/connections/callback once, then opens the add-repo
 * screen, where the repositories of the installation are listed.
 *
 * A person who is signed out when GitHub sends them back used to lose the installation.
 * The shell now keeps the callback's parameters in sessionStorage (this tab only, 30 minutes) before it sends the
 * person to sign in with returnTo=/connect/callback, and this page picks them up after sign-in. A GitHub install that
 * did not start in the app comes back without our `state`; the API then links it when GitHub's `code` proves the
 * signed-in person can access the installation (apps/api routes/connections.ts).
 */
import { ApiError } from '../../api/types.js';
import { fill, h } from '../dom.js';
import { renderError, renderExplained } from '../errors.js';
import { PROVIDER_LABEL } from '../model.js';
import { loading, pageHeader, type AppContext } from '../ui.js';
import { ADD_REPO_PATH } from './addRepo.js';

export const CALLBACK_STASH_KEY = 'vc-connect-callback';
export const CALLBACK_STASH_MS = 30 * 60_000;
const KEPT = ['installation_id', 'setup_action', 'state', 'code', 'error'] as const;

/** The callback parameters worth keeping (nothing else from the address bar is stored). */
export function callbackParams(params: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of KEPT) {
    const v = params[k];
    if (typeof v === 'string' && v && v.length <= 4000) out[k] = v;
  }
  return out;
}

/** Called by the shell before it sends a signed-out person to sign in. */
export function stashCallback(params: Record<string, string>, now: number, storage: Pick<Storage, 'setItem'> | undefined = sessionStore()): void {
  const kept = callbackParams(params);
  if (!Object.keys(kept).length) return;
  try {
    storage?.setItem(CALLBACK_STASH_KEY, JSON.stringify({ at: now, params: kept }));
  } catch {
    /* private mode or blocked storage: the person connects again */
  }
}

/** Reads and removes the kept parameters (once), if they are recent enough. */
export function takeCallback(now: number, storage: Pick<Storage, 'getItem' | 'removeItem'> | undefined = sessionStore()): Record<string, string> | null {
  try {
    const raw = storage?.getItem(CALLBACK_STASH_KEY);
    storage?.removeItem(CALLBACK_STASH_KEY);
    if (!raw) return null;
    const v = JSON.parse(raw) as { at?: unknown; params?: unknown };
    if (typeof v.at !== 'number' || now - v.at > CALLBACK_STASH_MS || now < v.at || !v.params || typeof v.params !== 'object') return null;
    const p = callbackParams(v.params as Record<string, string>);
    return Object.keys(p).length ? p : null;
  } catch {
    return null;
  }
}

function sessionStore(): Storage | undefined {
  try {
    return typeof window !== 'undefined' ? window.sessionStorage : undefined;
  } catch {
    return undefined;
  }
}

export async function showConnectCallback(ctx: AppContext, el: HTMLElement, routeParams: Record<string, string>): Promise<void> {
  // The code is single-use: drop it from the address bar so a reload cannot replay it.
  ctx.replaceUrl('/connect/callback');
  const fromUrl = callbackParams(routeParams);
  const params = Object.keys(fromUrl).length ? fromUrl : takeCallback(ctx.now()) ?? {};
  if (Object.keys(fromUrl).length) takeCallback(ctx.now()); // a fresh callback wins over an older kept one
  const back = h('p', null, h('a', { class: 'button', href: ADD_REPO_PATH }, 'Back to adding repositories'));
  if (params['setup_action'] === 'request' && !params['installation_id']) {
    fill(el, pageHeader('Waiting for approval'), h('p', null, 'An owner of your GitHub organisation needs to approve access. Once they do, come back and add your repositories.'), back);
    return;
  }
  const state = params['state'];
  const installationId = params['installation_id'];
  const code = params['code'];
  if (!state && !installationId) {
    fill(el, pageHeader('Connecting GitHub'), renderExplained({ message: 'GitHub sent you back here without the details we need.', next: 'Start again from the add repositories page.' }), back);
    return;
  }
  fill(el, pageHeader('Connecting GitHub'), loading('Confirming access with GitHub…'));
  try {
    const c = await ctx.api.finishConnection({
      ...(state ? { state } : {}),
      ...(code ? { code } : {}),
      ...(installationId ? { installationId } : {}),
      ...(params['error'] ? { error: params['error'] } : {}),
    });
    if (!ctx.alive()) return;
    ctx.announce(`${PROVIDER_LABEL[c.provider]} is connected. Pick the repositories to add.`);
    ctx.navigate(ADD_REPO_PATH, { replace: true });
  } catch (e) {
    if (!ctx.alive()) return;
    // GitHub's sign-in page found no installation of the App for this person: on to installing it.
    const install = hostUrlOf(e, 'no_installation', 'installUrl');
    if (install) {
      fill(el, pageHeader('Connecting GitHub'), loading('Opening GitHub to install our app…'));
      return ctx.redirect(install);
    }
    // GitHub sent only the installation id (no sign-in step during installation): its sign-in page confirms it is
    // this person's and comes straight back here with a code.
    const confirm = hostUrlOf(e, 'confirm_identity', 'authorizeUrl');
    if (confirm) {
      fill(el, pageHeader('Connecting GitHub'), loading('Confirming with GitHub…'));
      return ctx.redirect(confirm);
    }
    fill(el, pageHeader('The connection did not complete'), renderError(e), back);
  }
}

/** The GitHub page a `host_rejected` answer with this reason points to, only when it is https (never a script or app URL). */
function hostUrlOf(e: unknown, reason: 'no_installation' | 'confirm_identity', key: 'installUrl' | 'authorizeUrl'): string | undefined {
  if (!(e instanceof ApiError) || e.code !== 'host_rejected' || e.details['reason'] !== reason) return undefined;
  const raw = e.details[key];
  if (typeof raw !== 'string') return undefined;
  try {
    return new URL(raw).protocol === 'https:' ? raw : undefined;
  } catch {
    return undefined;
  }
}
