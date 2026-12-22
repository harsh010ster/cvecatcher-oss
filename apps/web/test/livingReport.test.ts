// @vitest-environment happy-dom
/**
 * The repository page /repos/<repo> against the mock api (the latest saved report, plain), the audit
 * document's cards as text, the http client for the timeline, and accessibility (AA contrast of the colour pairs).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { HttpApiClient } from '../src/api/client.js';
import { MockApiClient, createMockUpstream, type MockApiOptions } from '../src/api/mock.js';
import type { ApiClient } from '../src/api/types.js';
import { mountApp, type MountedApp } from '../src/client/app.js';

let root: HTMLElement;
let app: MountedApp | undefined;
const T0 = Date.parse('2026-11-28T12:00:00.000Z');
const ORDERS = '/repos/repo-github-acme-orders';
const PAYMENTS = '/repos/repo-github-acme-payments';

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
  try {
    window.localStorage.clear();
  } catch {
    /* ignore */
  }
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  document.body.replaceChildren();
  vi.restoreAllMocks();
});

const mock = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect', 'watch', 'fix'], now: () => T0, history: true, ...o });
async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
}
async function start(api: ApiClient, path: string): Promise<MountedApp> {
  app = mountApp(root, api, { path, history: false, listen: false, now: () => T0, pollMs: 3000, setTimeout: () => 0, redirect: () => undefined });
  await app.ready;
  await settle();
  return app;
}
const text = (sel = 'main') => (document.querySelector(sel)?.textContent ?? '').replace(/\s+/g, ' ');

describe('repository page (/repos/<repo>)', () => {
  it('shows the latest saved report as it is, with links to the findings and the earlier reports; no action cards', async () => {
    await start(mock(), ORDERS);
    expect(document.querySelector('main h1')!.textContent).toBe('acme/orders');
    expect(text('.page-head .lede')).toBe('Last scanned 28 Nov 2026 10:00 UTC · 1 open finding now');
    expect(document.querySelector<HTMLAnchorElement>('.repo-links a[href^="/findings"]')!.getAttribute('href')).toBe('/findings?repo=acme%2Forders');
    expect(document.querySelector<HTMLAnchorElement>('.repo-links a[href^="/reports?"]')!.getAttribute('href')).toBe('/reports?repo=repo-github-acme-orders');
    expect(text('.latest-report .audit-title')).toBe('acme/orders');
    expect(text('.latest-report .scan-report-summary')).toBe('We found 1 finding in acme/orders: 1 open.');
    expect(text('.latest-report .scan-report-findings tbody')).toContain('CVE-2021-44228');
    // No "What to do", no build-tool group, no change strip, no ranking.
    expect(document.querySelector('.action-card, .dev-group, .change-strip, .filter-bar')).toBeNull();
    expect(text()).not.toMatch(/What to do|Only in your build tools/);
  });

  it('a repository without a saved report says so and still links to its findings', async () => {
    const api = mock();
    vi.spyOn(api, 'listScanReports').mockResolvedValue({ items: [], nextBefore: null });
    await start(api, PAYMENTS);
    expect(text('main .empty')).toBe('No saved report yet. One is saved when the next scan of this repository finishes.');
    expect(document.querySelector<HTMLAnchorElement>('.repo-links a[href^="/findings"]')!.getAttribute('href')).toBe('/findings?repo=acme%2Fpayments');
  });

  it('says plainly when the repository is unknown', async () => {
    await start(mock(), '/repos/repo-nope');
    expect(text()).toContain('Could not load this repository');
  });
});

describe('audit document', () => {
  it('lists the action cards as text, in the report\'s order and wording', async () => {
    await start(mock(), '/reports/audit?repo=repo-github-acme-payments');
    const pre = document.querySelector('.audit-cards')!.textContent!;
    expect(pre.split('\n').slice(0, 3)).toEqual([
      'Fix this week · fixes 1 vulnerability',
      'Upgrade lodash 4.17.20 → 4.17.21 (patch, within your version range)',
      '  Where: package.json (lodash)',
    ]);
  });
});

describe('HttpApiClient: GET /v1/repos/:repo/timeline', () => {
  it('parses the timeline from the mock upstream', async () => {
    const api = mock();
    const upstream = createMockUpstream(api);
    const urls: string[] = [];
    const client = new HttpApiClient({
      fetch: async (url, init) => {
        urls.push(`${init.method} ${url}`);
        const res = await upstream({ method: init.method as 'GET', path: url, headers: init.headers });
        const t = new TextDecoder().decode(res.body);
        return { status: res.status, ok: res.status < 400, json: async () => JSON.parse(t) };
      },
    });
    const t = await client.getRepoTimeline('repo-github-acme-payments', 5);
    expect(urls.at(-1)).toBe('GET /v1/repos/repo-github-acme-payments/timeline?limit=5');
    expect(t.repo).toEqual({ targetId: 'repo-github-acme-payments', ref: 'acme/payments' });
    expect(t.entries).toHaveLength(5);
    expect(t.entries[0]).toMatchObject({ checkedAt: '2026-11-28T10:00:00.000Z', fixedCount: 1, quiet: false, revision: null });
    expect(t.exact).toBe(false);
    await expect(client.getRepoTimeline('repo-nope')).rejects.toMatchObject({ status: 404 });
  });
});

// ---------------------------------------------------------------- accessibility

function luminance(hex: string): number {
  const v = hex.replace('#', '');
  const full = v.length === 3 ? [...v].map((c) => c + c).join('') : v;
  const [r, g, b] = [0, 2, 4].map((i) => parseInt(full.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: string, b: string): number {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p) as [number, number];
  return (x + 0.05) / (y + 0.05);
}

describe('accessibility', () => {
  const css = readFileSync(join(process.cwd(), 'static', 'styles.css'), 'utf8');
  const tokens = (block: string) => Object.fromEntries([...block.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-f]{3,6})\b/gi)].map((m) => [m[1]!, m[2]!]));
  // One dark theme ("Vault"): the base tokens are the first :root block, the report tokens the :root block with --rp-y.
  const t = { ...tokens(css.slice(0, css.indexOf('}'))), ...tokens(css.slice(css.indexOf('--rp-y'), css.indexOf('}', css.indexOf('--rp-y')))) };

  it('has one dark theme: no light variant and no theme switch in the stylesheet', () => {
    expect(css).not.toContain('prefers-color-scheme');
    expect(css).not.toContain('data-theme');
    expect(t['bg']).toBe('#0a1210');
  });

  it('meets AA (4.5:1) for the text colours on the dark backgrounds', () => {
    const pairs = [
      ['text', 'rp-card'], ['muted', 'rp-card'], ['rp-late', 'rp-late-bg'], ['rp-ok', 'rp-ok-bg'], ['accent', 'rp-card'], ['text', 'rp-paper'],
      ['text', 'bg'], ['text-2', 'surface'], ['muted', 'bg'], ['muted', 'surface'], ['muted', 'surface-2'], ['accent', 'bg'], ['accent-fg', 'accent'],
      ['critical', 'surface'], ['high', 'surface'], ['medium', 'surface'], ['low', 'surface'], ['kev-fg', 'kev-bg'], ['ok', 'ok-bg'],
      ['warn-fg', 'warn-bg'], ['error-fg', 'error-bg'], ['gap-fg', 'gap-bg'], ['ai-fg', 'ai-bg'], ['danger', 'surface'], ['danger-fg', 'danger'],
    ] as const;
    for (const [fg, bg] of pairs) {
      expect(t[fg], `token --${fg}`).toBeDefined();
      expect(t[bg], `token --${bg}`).toBeDefined();
      expect(contrast(t[fg]!, t[bg]!), `${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
    }
    // Fixed pairs: urgency labels, severity chips, the "now exploited" and "EPSS up" badges, the active chip.
    for (const [fg, bg] of [['#e3c36f', '#0a1210'], ['#ffffff', '#b8460b'], ['#ffffff', '#a3142a'], ['#0a1210', '#e3c36f'], ['#0a1210', '#f0b429'], ['#173a66', '#d6e2f3']] as const) {
      expect(contrast(fg, bg), `${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
    }
    expect(contrast('#000000', '#ffffff')).toBeCloseTo(21, 5);
  });
});
