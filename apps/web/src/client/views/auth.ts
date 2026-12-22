/**
 * Signing in and joining:
 * - /sign-in: "Sign in with GitHub" (sign-in is through the Git host only). Other Git hosts, Google and
 *   the e-mail magic link appear only while GET /v1/auth/providers lists them (their login-* flags; all off by default);
 *   when that list cannot be read, GitHub only. Provider buttons are full-page navigations to /v1/auth/<provider>/start
 *   (the api 302s to the provider).
 * - /sign-in/email?token=: the magic-link landing page. It never uses the token by itself: one click POSTs it to
 *   the web server (POST /auth/email/verify), so corporate link scanners that open every URL cannot burn it.
 * - /invite/<id>?token=: shows the invited address, accept an invite (sign in first if needed), then switch to
 *   that workspace. A GitHub account whose verified addresses include the invited one accepts without the token.
 */
import { signInUrl } from '../../api/client.js';
import type { AuthProvider } from '../../api/types.js';
import { fill, h } from '../dom.js';
import { explainCode, renderError, renderExplained } from '../errors.js';
import { SIGN_IN_LABEL } from '../model.js';
import { safeAppPath } from '../router.js';
import { busy, errorSlot, field, type AppContext } from '../ui.js';

/** The order of the buttons; only the ones GET /v1/auth/providers lists are shown (GitHub always). */
const PROVIDERS = ['github', 'gitlab', 'bitbucket', 'microsoft', 'google'] as const;
/** The list when GET /v1/auth/providers cannot be read: the launch method only, never one that may be off. */
export const FALLBACK_PROVIDERS: readonly AuthProvider[] = [{ key: 'github' }];
export const NEW_HERE = 'New here? Signing in creates your account.';
export const MAGIC_LINK_VERIFY_PATH = '/auth/email/verify';

/** What the sign-in pieces need: also usable before a session exists. */
export interface PublicContext {
  api: AppContext['api'];
  navigate: AppContext['navigate'];
  redirect: AppContext['redirect'];
  replaceUrl: AppContext['replaceUrl'];
  restart: AppContext['restart'];
  alive: AppContext['alive'];
  signedIn: boolean;
}

function providerButtons(providers: readonly AuthProvider[], returnTo: string | undefined, ctx: PublicContext): HTMLElement {
  const enabled = new Set(['github', ...providers.map((p) => p.key)]);
  const opts = returnTo ? { returnTo } : {};
  const list = PROVIDERS.filter((p) => enabled.has(p));
  const hostInput = h('input', { type: 'url', name: 'gitlab-host', placeholder: 'https://gitlab.example.com', inputmode: 'url', autocomplete: 'url' }) as HTMLInputElement;
  const hostError = errorSlot();
  const selfManaged = enabled.has('gitlab')
    ? h(
        'details',
        { class: 'self-managed' },
        h('summary', null, 'Self-managed GitLab?'),
        h(
          'form',
          {
            class: 'inline-form',
            onsubmit: (e: Event) => {
              e.preventDefault();
              const v = hostInput.value.trim().replace(/\/+$/, '');
              if (!/^https:\/\/[^\s/?#]+$/.test(v)) {
                hostError.el.replaceChildren(renderExplained({ message: 'That is not the address of a GitLab server.', next: 'Enter its https address without a path, e.g. https://gitlab.example.com.' }));
                hostInput.setAttribute('aria-invalid', 'true');
                hostInput.focus();
                return;
              }
              ctx.redirect(signInUrl('gitlab', { ...opts, host: v }));
            },
          },
          field('Your GitLab server address', hostInput),
          hostError.el,
          h('button', { type: 'submit', class: 'button' }, 'Continue with your GitLab'),
        ),
      )
    : null;
  return h(
    'div',
    { class: 'provider-buttons' },
    list.map((p) => h('a', { class: `button provider provider-${p}${p === 'github' ? ' primary' : ''}`, href: signInUrl(p, opts), 'data-full-nav': true }, `Sign in with ${SIGN_IN_LABEL[p]}`)),
    selfManaged,
  );
}

function emailForm(enabled: boolean, returnTo: string | undefined, ctx: PublicContext): HTMLElement | null {
  if (!enabled) return null;
  const email = h('input', { type: 'email', name: 'email', required: true, autocomplete: 'email', inputmode: 'email' }) as HTMLInputElement;
  const errors = errorSlot();
  const done = h('div', { role: 'status', 'aria-live': 'polite' });
  const submit = h('button', { type: 'submit', class: 'button' }, 'Email me a sign-in link');
  const form = h('form', { class: 'email-form', novalidate: true }, field('Work email', email), errors.el, submit, done);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    errors.clear();
    const v = email.value.trim();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)) {
      errors.el.replaceChildren(renderExplained({ message: 'That is not an email address.', next: 'Enter the address you use at work, e.g. you@company.com.' }));
      email.setAttribute('aria-invalid', 'true');
      email.focus();
      return;
    }
    email.removeAttribute('aria-invalid');
    void busy(submit, 'Sending…', () => ctx.api.startEmailSignIn(v, returnTo)).then(
      () => {
        done.replaceChildren(h('div', { class: 'alert success' }, h('p', null, `Check your inbox: we sent a sign-in link to ${v}.`), h('p', null, 'It works once and expires in 15 minutes. No email after a few minutes? Check spam, or send another.')));
      },
      (err: unknown) => errors.show(err),
    );
  });
  return h('section', { 'aria-labelledby': 'email-title', class: 'email-sign-in' }, h('h2', { id: 'email-title' }, 'Or sign in with email'), form);
}

/** The enabled methods, or GitHub only when the list cannot be read. */
async function loadProviders(ctx: PublicContext): Promise<AuthProvider[]> {
  try {
    return await ctx.api.listProviders();
  } catch {
    return [...FALLBACK_PROVIDERS];
  }
}

export async function showSignIn(ctx: PublicContext, el: HTMLElement, route: { error?: string; returnTo?: string }): Promise<void> {
  const returnTo = route.returnTo ? safeAppPath(route.returnTo) : undefined;
  const providers = await loadProviders(ctx);
  if (!ctx.alive()) return;
  fill(
    el,
    h(
      'section',
      { class: 'sign-in card-narrow' },
      h('h1', null, 'Sign in to cvecatcher'),
      h('p', { class: 'lede' }, NEW_HERE),
      route.error ? renderExplained(explainCode(route.error), 'Sign-in did not work.') : null,
      providerButtons(providers, returnTo, ctx),
      emailForm(providers.some((p) => p.key === 'email'), returnTo, ctx),
      h('p', { class: 'muted small' }, 'From GitHub we receive your user id, your login and your verified e-mail address: for your account, to contact you about it, and to keep a record of which repositories you scanned. Signing in gives us no access to your code; connecting repositories is a separate step. Your workspace gets its own encryption key: findings, repository names and package lists are encrypted with it.'),
    ),
  );
}

export function showMagicLink(ctx: PublicContext, el: HTMLElement, token: string | undefined): void {
  if (!token) {
    fill(el, h('section', { class: 'card-narrow' }, h('h1', null, 'This sign-in link is incomplete'), renderExplained(explainCode('link_invalid')), h('p', null, h('a', { class: 'button', href: '/sign-in' }, 'Go to sign-in'))));
    return;
  }
  // Keep the one-time token out of the address bar, history and any later Referer.
  ctx.replaceUrl('/sign-in/email');
  fill(
    el,
    h(
      'section',
      { class: 'card-narrow' },
      h('h1', null, 'Finish signing in'),
      h('p', null, 'Click the button to sign in on this device.'),
      h(
        'form',
        { method: 'post', action: MAGIC_LINK_VERIFY_PATH, class: 'magic-form' },
        h('input', { type: 'hidden', name: 'token', value: token }),
        h('button', { type: 'submit', class: 'button primary', 'data-autofocus': true }, 'Sign in to cvecatcher'),
      ),
      h('p', { class: 'muted small' }, 'Why a button? Email security scanners open links automatically; asking for one click keeps them from using up your one-time link.'),
    ),
  );
}

export async function showInvite(ctx: PublicContext, el: HTMLElement, route: { id: string; token?: string }): Promise<void> {
  const here = `/invite/${encodeURIComponent(route.id)}${route.token ? `?token=${encodeURIComponent(route.token)}` : ''}`;
  // The invited address, read with the invite token (nothing without it).
  const preview = route.token ? await ctx.api.previewInvite(route.id, route.token).catch(() => null) : null;
  if (!ctx.alive()) return;
  const invitedLine = preview
    ? h('p', { class: 'invited' }, 'This invitation was sent to ', h('strong', null, preview.email), '. Sign in with a GitHub account that has this address verified.')
    : h('p', null, 'Sign in with a GitHub account that has the invited address verified.');
  if (!ctx.signedIn) {
    const providers = await loadProviders(ctx);
    if (!ctx.alive()) return;
    fill(
      el,
      h(
        'section',
        { class: 'card-narrow' },
        h('h1', null, 'You are invited to a workspace'),
        invitedLine,
        h('p', { class: 'lede' }, NEW_HERE),
        providerButtons(providers, here, ctx),
        emailForm(providers.some((p) => p.key === 'email'), here, ctx),
      ),
    );
    return;
  }
  const errors = errorSlot();
  const accept = h('button', { type: 'button', class: 'button primary', 'data-autofocus': true }, 'Accept and open the workspace');
  accept.addEventListener('click', () => {
    errors.clear();
    void busy(accept, 'Joining…', async () => {
      const m = await ctx.api.acceptInvite(route.id, route.token);
      await ctx.api.switchWorkspace(m.tenantId);
      return m;
    }).then(
      () => void ctx.restart('/'),
      (e: unknown) => errors.show(e),
    );
  });
  fill(el, h('section', { class: 'card-narrow' }, h('h1', null, 'Join the workspace'), h('p', null, 'You were invited to join a workspace on cvecatcher. Accepting adds it to your workspace switcher.'), preview ? invitedLine : null, errors.el, accept, h('p', null, h('a', { href: '/' }, 'Not now'))));
}

/** Shown when a signed-in view needs a session that ended. */
export function renderSignedOut(e: unknown): HTMLElement {
  return h('section', { class: 'card-narrow' }, h('h1', null, 'Please sign in'), renderError(e));
}
