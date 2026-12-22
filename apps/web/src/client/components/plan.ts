/**
 * WP-115 "tick an upgrade": in "What to do" and on the reports page, each upgrade has a checkbox. With Fix and an
 * open fix PR, ticking it opens the PR (and the row links it); otherwise it marks the upgrade "planned" for this
 * person only. Planned upgrades live in this browser (localStorage per workspace), never on the server: a
 * convenience, so every access is wrapped and the page works without storage.
 */
import { h, uid } from '../dom.js';

export interface PlanStore {
  has(key: string): boolean;
  set(key: string, planned: boolean): void;
  count(): number;
}

const PREFIX = 'vc.planned.';

function safeStorage(): Storage | undefined {
  try {
    return typeof localStorage === 'undefined' ? undefined : localStorage;
  } catch {
    return undefined;
  }
}

/** The person's planned upgrades in this workspace. Falls back to memory when storage is unavailable. */
export function planStore(tenantId: string, storage: Storage | undefined = safeStorage()): PlanStore {
  const key = PREFIX + tenantId;
  let mem = new Set<string>();
  try {
    const raw = storage?.getItem(key);
    const v = raw ? (JSON.parse(raw) as unknown) : [];
    if (Array.isArray(v)) mem = new Set(v.filter((x): x is string => typeof x === 'string').slice(0, 500));
  } catch {
    /* unreadable: start empty */
  }
  const save = () => {
    try {
      storage?.setItem(key, JSON.stringify([...mem].sort()));
    } catch {
      /* private mode or quota: keep it for this page only */
    }
  };
  return {
    has: (k) => mem.has(k),
    set(k, planned) {
      if (planned) mem.add(k);
      else mem.delete(k);
      save();
    },
    count: () => mem.size,
  };
}

export const upgradeKey = (u: { ecosystem: string; packageName: string; to: string }): string => `${u.ecosystem}|${u.packageName}|${u.to}`;

export interface TickOptions {
  key: string;
  label: string;
  store: PlanStore;
  /** Fix entitled and a PR is open: ticking opens it. */
  prUrl?: string;
  openUrl?: (url: string) => void;
  onChange?: (planned: boolean) => void;
}

/** A labelled checkbox: "Planned" (or "Open the fix PR" when there is one). */
export function renderTick(o: TickOptions): HTMLElement {
  const id = uid('plan');
  const box = h('input', { type: 'checkbox', id, class: 'plan-tick', checked: o.store.has(o.key), 'data-plan': o.key }) as HTMLInputElement;
  box.addEventListener('change', () => {
    o.store.set(o.key, box.checked);
    if (box.checked && o.prUrl) (o.openUrl ?? ((u: string) => void window.open(u, '_blank', 'noopener,noreferrer')))(o.prUrl);
    o.onChange?.(box.checked);
  });
  return h(
    'span',
    { class: 'plan' },
    box,
    h('label', { for: id }, h('span', { class: 'visually-hidden' }, `${o.label}: `), o.prUrl ? 'Open the fix PR' : 'Planned'),
  );
}
