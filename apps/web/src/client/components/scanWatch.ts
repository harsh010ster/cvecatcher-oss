/**
 * Polls GET /v1/scan-progress for a set of repositories and keeps their scan cards (scanProgress.ts) up to
 * date in one list: remembers each scan's numbers, when it started and last moved, loads the finished report's
 * counts for the final line, and wires "Try again" and "Report this problem". Stops polling when every scan has
 * finished or stopped, or the page is left.
 */
import { ApiError, type ScanProgress } from '../../api/types.js';
import { fill, h } from '../dom.js';
import { renderError } from '../errors.js';
import type { AppContext } from '../ui.js';
import { failureText, remember, renderScanCard, type ScanMemory, type ScanResult } from './scanProgress.js';
import { openSuggestDialog } from './suggest.js';

export interface WatchedRepo {
  id: string;
  name: string;
  reportHref: string;
  /** Client time the scan started (default: when watching began). */
  startedAt?: number;
}

interface State {
  repo: WatchedRepo;
  p: ScanProgress;
  memory: ScanMemory;
  startedAt: number;
  lastMovedAt: number;
  key: string;
  result?: ScanResult | null;
}

export interface ScanWatch {
  el: HTMLElement;
  /** Adds repositories (a new scan for one already watched starts its card again). */
  watch(repos: readonly WatchedRepo[]): void;
}

export function scanWatch(ctx: AppContext, opts: { onFinished?: (id: string) => void } = {}): ScanWatch {
  const list = h('ul', { class: 'scan-cards', 'aria-live': 'polite' });
  const problem = h('div', { class: 'scan-poll-error' });
  const el = h('div', { class: 'scan-watch' }, problem, list);
  const states = new Map<string, State>();
  let timer = false;

  const fresh = (repo: WatchedRepo): State => {
    const t = repo.startedAt ?? ctx.now();
    return { repo, p: { targetId: repo.id, stage: 'queued' }, memory: {}, startedAt: t, lastMovedAt: t, key: '' };
  };

  const retry = (st: State) => (b: HTMLButtonElement) => {
    b.disabled = true;
    b.textContent = 'Starting…';
    ctx.api.rescanRepo(st.repo.id).then(
      () => {
        states.set(st.repo.id, fresh({ ...st.repo, startedAt: ctx.now() }));
        ctx.announce(`A new scan of ${st.repo.name} started.`);
        draw();
        schedule(true);
      },
      (e: unknown) => {
        // Too soon: count down on the button and turn it back on by itself, so a stopped scan never stays stuck.
        const wait = e instanceof ApiError && e.code === 'retry_too_soon' ? Number(e.details['retryAfterSeconds']) : NaN;
        if (Number.isFinite(wait) && wait > 0) {
          fill(problem, renderError(e, 'The scan could not be started again yet'));
          let left = Math.ceil(wait);
          const step = () => {
            if (!b.isConnected) return;
            if (left <= 0) {
              b.disabled = false;
              b.textContent = 'Try again';
              fill(problem);
              return;
            }
            b.textContent = `Try again in ${left} s`;
            left -= 1;
            ctx.setTimeout(step, 1000);
          };
          step();
          return;
        }
        b.disabled = false;
        b.textContent = 'Try again';
        fill(problem, renderError(e, 'The scan could not be started again'));
      },
    );
  };

  const report = (st: State) => (b: HTMLButtonElement) => {
    const why = st.p.stage === 'failed' ? failureText(st.p) : 'The scan is taking longer than usual.';
    openSuggestDialog({
      api: ctx.api,
      trigger: b,
      announce: ctx.announce,
      prefill: { topic: 'problem', text: `The scan of ${st.repo.name} did not finish. The app said: "${why}"${st.p.cause ? ` (cause: ${st.p.cause})` : ''}. ` },
    });
  };

  const draw = () => {
    const now = ctx.now();
    fill(
      list,
      [...states.values()].map((st) =>
        renderScanCard(st.p, {
          name: st.repo.name,
          reportHref: st.repo.reportHref,
          startedAt: st.startedAt,
          now,
          memory: st.memory,
          lastMovedAt: st.lastMovedAt,
          result: st.result ?? null,
          canRetry: ctx.canAct,
          onRetry: retry(st),
          onReport: report(st),
        }),
      ),
    );
  };

  const finished = (p: ScanProgress) => p.stage === 'done' || p.stage === 'failed';

  const tick = async (): Promise<void> => {
    timer = false;
    if (!ctx.alive()) return;
    const open = [...states.values()].filter((s) => !finished(s.p));
    if (!open.length) return;
    try {
      const got = await ctx.api.getScanProgress(open.map((s) => s.repo.id));
      fill(problem);
      if (!ctx.alive()) return;
      const now = ctx.now();
      for (const p of got) {
        const st = states.get(p.targetId);
        if (!st) continue;
        const key = `${p.stage}|${p.detail ?? ''}|${p.done ?? ''}|${p.packages ?? ''}`;
        if (key !== st.key) {
          st.key = key;
          // The API's own clock for when it last moved, when it sends one; else when we saw it change.
          const api = p.updatedAt ? Date.parse(p.updatedAt) : NaN;
          st.lastMovedAt = Number.isNaN(api) ? now : Math.min(now, api);
        }
        st.p = p;
        st.memory = remember(st.memory, p);
        if (p.stage === 'done') {
          ctx.announce(`The scan of ${st.repo.name} finished.`);
          opts.onFinished?.(st.repo.id);
          void ctx.api.getReportSummary(st.repo.id).then(
            (s) => {
              st.result = { open: s.tiles.open, withFix: s.tiles.withFix };
              if (ctx.alive()) draw();
            },
            () => undefined,
          );
        } else if (p.stage === 'failed') ctx.announce(`The scan of ${st.repo.name} stopped.`);
      }
    } catch (e) {
      if (!ctx.alive()) return;
      fill(problem, renderError(e, 'We could not check on the scan just now; we keep trying.'));
    }
    draw();
    schedule(false);
  };

  const schedule = (now: boolean) => {
    if (timer) return;
    const open = [...states.values()].filter((s) => !finished(s.p));
    if (!open.length) return;
    // A stale scan keeps being polled (it may still finish), just as often.
    timer = true;
    if (now) void tick();
    else ctx.setTimeout(() => void tick(), ctx.pollMs);
  };

  return {
    el,
    watch(repos) {
      for (const r of repos) states.set(r.id, fresh(r));
      draw();
      schedule(true);
    },
  };
}

