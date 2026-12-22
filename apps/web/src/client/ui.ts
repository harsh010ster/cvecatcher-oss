/**
 * Shared building blocks of the views: the app context each view gets, form fields with labels, dialogs (focus
 * trap, Escape, focus return), confirmation, copy-to-clipboard. All text goes in as text nodes (dom.ts).
 */
import type { Product, Team } from '@cvecatcher/contracts';
import type { ApiClient, FeatureFlags, Session } from '../api/types.js';
import { h, icon, uid, type Child } from './dom.js';
import { renderError } from './errors.js';

/** What a view may use. A fresh context per render: `alive()` turns false once the user navigated away. */
export interface AppContext {
  api: ApiClient;
  session: Session;
  teams: Team[];
  entitled: ReadonlySet<Product>;
  /** owner or admin of the current workspace (or a non-hosted tenant admin). */
  canManage: boolean;
  isOwner: boolean;
  /** Viewers cannot act on findings. */
  canAct: boolean;
  /** The workspace's feature flags (from GET /v1/me). */
  flags: FeatureFlags;
  now(): number;
  /** In-app navigation (pushState + render). */
  navigate(path: string, opts?: { replace?: boolean }): void;
  /** Full-page navigation: Git host pages and /v1 sign-in routes. */
  redirect(url: string): void;
  /**
   * Opens a new tab NOW (inside the click, so popup blockers allow it) and returns how to send it to a URL that is
   * only known after an await, or to close it. null when the browser refused the tab.
   */
  openTab(): { go(url: string): void; close(): void } | null;
  /** Rewrites the address bar without rendering (strip one-time tokens from the URL). */
  replaceUrl(path: string): void;
  /** Reloads the session (after a workspace switch, invite, sign-in) and shows `path`. */
  restart(path: string): Promise<void>;
  alive(): boolean;
  /** Polling interval of the first-scan view. */
  pollMs: number;
  /** Timer (tests use fake timers). */
  setTimeout(fn: () => void, ms: number): unknown;
  /** Polite announcement in the global live region (screen readers) and the toast. */
  announce(message: string): void;
}

export function pageHeader(title: string, lede?: Child, actions?: Child): HTMLElement {
  return h('header', { class: 'page-head' }, h('div', null, h('h1', null, title), lede ? h('p', { class: 'lede' }, lede) : null), actions ? h('div', { class: 'page-actions' }, actions) : null);
}

export function loading(text = 'Loading…'): HTMLElement {
  return h('p', { class: 'status', role: 'status', 'aria-live': 'polite' }, text);
}

export function panel(title: string, text: Child, kind: 'info' | 'error' | 'success' = 'info'): HTMLElement {
  return h('section', { class: `panel ${kind}`, role: kind === 'error' ? 'alert' : null }, h('h1', null, title), h('p', null, text));
}

export function errorPage(title: string, e: unknown): HTMLElement {
  return h('section', { class: 'panel' }, h('h1', null, title), renderError(e));
}

/** A labelled control; `hint` is wired with aria-describedby. */
export function field(label: string, control: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement, hint?: string): HTMLElement {
  if (!control.id) control.id = uid('f');
  const hintEl = hint ? h('p', { class: 'hint', id: `${control.id}-hint` }, hint) : null;
  if (hintEl) control.setAttribute('aria-describedby', hintEl.id);
  return h('div', { class: 'field' }, h('label', { for: control.id }, label), control, hintEl);
}

export function select(name: string, options: readonly (readonly [string, string])[], value?: string): HTMLSelectElement {
  const el = h('select', { name }, options.map(([v, t]) => h('option', { value: v }, t)));
  if (value !== undefined) el.value = value;
  return el;
}

/** Inline result line under a form (role=status, polite). */
export function statusLine(): { el: HTMLElement; set(text: string, kind?: 'ok' | 'info'): void; clear(): void } {
  const el = h('p', { class: 'form-status', role: 'status', 'aria-live': 'polite' });
  return {
    el,
    set(text, kind = 'ok') {
      el.className = `form-status ${kind}`;
      el.textContent = text;
    },
    clear() {
      el.textContent = '';
    },
  };
}

/** Where a form shows its API error (replaced on each failure, cleared on success). */
export function errorSlot(): { el: HTMLElement; show(e: unknown): void; clear(): void } {
  const el = h('div', { class: 'error-slot' });
  return {
    el,
    show(e) {
      el.replaceChildren(renderError(e));
    },
    clear() {
      el.replaceChildren();
    },
  };
}

/** Disables a button while `work` runs and restores its label. */
export async function busy<T>(btn: HTMLButtonElement, label: string, work: () => Promise<T>): Promise<T> {
  const old = [...btn.childNodes];
  btn.disabled = true;
  btn.setAttribute('aria-busy', 'true');
  btn.textContent = label;
  try {
    return await work();
  } finally {
    btn.disabled = false;
    btn.removeAttribute('aria-busy');
    btn.replaceChildren(...old);
  }
}

export function copyButton(text: () => string, label = 'Copy'): HTMLButtonElement {
  const btn = h('button', { type: 'button', class: 'button subtle' }, label);
  btn.addEventListener('click', () => {
    const done = () => {
      btn.textContent = 'Copied';
      setTimeout(() => (btn.textContent = label), 2000);
    };
    try {
      const clip = navigator.clipboard;
      if (clip) void clip.writeText(text()).then(done, () => (btn.textContent = 'Select and copy the text'));
      else btn.textContent = 'Select and copy the text';
    } catch {
      btn.textContent = 'Select and copy the text';
    }
  });
  return btn;
}

// ---------------------------------------------------------------- dialogs

const FOCUSABLE = 'a[href], button:not([disabled]), select:not([disabled]), input:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function focusables(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>(FOCUSABLE)].sort((a, b) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1));
}

/**
 * Shows a dialog over the page: moves focus into it, traps Tab, closes on Escape or backdrop click, and returns
 * focus to the element that opened it. Returns a close function.
 */
export function openDialog(dialog: HTMLElement, opts: { onClose?: () => void; returnFocus?: HTMLElement | null } = {}): () => void {
  const backdrop = h('div', { class: 'backdrop', 'data-testid': 'backdrop' });
  const layer = h('div', { class: 'dialog-layer' }, backdrop, dialog);
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    document.removeEventListener('keydown', onKey, true);
    layer.remove();
    if (opts.returnFocus?.isConnected) opts.returnFocus.focus();
    opts.onClose?.();
  };
  const onKey = (e: KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
    } else if (e.key === 'Tab') {
      const items = focusables(dialog);
      if (!items.length) return;
      const first = items[0]!;
      const last = items[items.length - 1]!;
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  };
  backdrop.addEventListener('click', close);
  document.addEventListener('keydown', onKey, true);
  document.body.appendChild(layer);
  (dialog.querySelector<HTMLElement>('[data-autofocus]') ?? focusables(dialog)[0])?.focus();
  return close;
}

/** A modal with a title, a body and a close button. */
export function modal(title: string, body: Child, opts: { returnFocus?: HTMLElement | null; onClose?: () => void } = {}): { el: HTMLElement; close(): void } {
  const titleId = uid('dialog-title');
  let close: () => void = () => undefined;
  const el = h(
    'div',
    { class: 'dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId },
    h('header', { class: 'dialog-head' }, h('h2', { id: titleId }, title), h('button', { type: 'button', class: 'icon-button', 'aria-label': 'Close', onclick: () => close() }, icon('close'))),
    h('div', { class: 'dialog-body' }, body),
  );
  close = openDialog(el, opts);
  return { el, close };
}

/** Asks before something destructive. Resolves true on confirm. */
export function confirmAction(opts: { title: string; text: Child; confirm: string; returnFocus?: HTMLElement | null }): Promise<boolean> {
  return new Promise((resolve) => {
    let decided = false;
    const decide = (v: boolean) => {
      if (decided) return;
      decided = true;
      resolve(v);
      m.close();
    };
    const yes = h('button', { type: 'button', class: 'button danger', onclick: () => decide(true) }, opts.confirm);
    const no = h('button', { type: 'button', class: 'button subtle', 'data-autofocus': true, onclick: () => decide(false) }, 'Cancel');
    const m = modal(opts.title, [h('p', null, opts.text), h('div', { class: 'form-actions' }, no, yes)], { returnFocus: opts.returnFocus ?? null, onClose: () => decide(false) });
  });
}
