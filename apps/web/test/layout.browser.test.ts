/**
 * WP-127, in a real browser: after each navigation the page top (its heading, and on phones the menu bar) is in view,
 * and Back restores the scroll position. Runs when Playwright and its Chromium are installed (the dev container has
 * them); skipped otherwise, so CI without a browser stays green.
 */
import { createRequire } from 'node:module';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { MockApiClient, createMockUpstream } from '../src/api/mock.js';
import { buildStaticBundle } from '../src/build.js';
import { createWebServer } from '../src/server.js';

interface PwPage {
  goto(url: string): Promise<unknown>;
  waitForSelector(sel: string): Promise<unknown>;
  waitForFunction(fn: string): Promise<unknown>;
  evaluate<T>(fn: string): Promise<T>;
  click(sel: string): Promise<void>;
  isVisible(sel: string): Promise<boolean>;
  goBack(): Promise<unknown>;
  close(): Promise<void>;
}
interface PwBrowser {
  newPage(o: { viewport: { width: number; height: number }; bypassCSP?: boolean }): Promise<PwPage>;
  close(): Promise<void>;
}

async function launch(): Promise<PwBrowser | undefined> {
  try {
    const pw = createRequire(import.meta.url)('playwright') as { chromium: { launch(): Promise<PwBrowser> } };
    return await pw.chromium.launch();
  } catch {
    return undefined;
  }
}

const browser = await launch();
let base = '';
let server: Server | undefined;
let api: MockApiClient;

beforeAll(async () => {
  if (!browser) return;
  const out = join(await mkdtemp(join(tmpdir(), 'vc-web-layout-')), 'public');
  await buildStaticBundle({ outDir: out, minify: false });
  // A long scan, so /repos shows a progress card while the layout is measured.
  api = new MockApiClient({ world: 'demo', products: ['detect', 'watch', 'fix'], roles: ['tenant-admin', 'platform-admin'], history: true, scanMs: 600_000 });
  await api.addRepos([{ connectionId: 'conn-github-acme', fullName: 'acme/docs', environment: 'prod', internetFacing: false }]);
  server = createWebServer({ staticDir: () => out, upstream: createMockUpstream(api), logger: new RecordingLogger() });
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}, 120_000);
afterAll(async () => {
  await browser?.close();
  if (server) await new Promise((r) => server!.close(r));
});

// The menu pages; the long Findings page comes last (Back restores its scroll). The Overview is short since
// now, so a scroll position on it could not be restored meaningfully.
const PATHS = ['/repos', '/settings', '/reports', '/', '/findings'];
const SIZES = [
  { name: 'desktop', viewport: { width: 1440, height: 900 } },
  { name: 'phone', viewport: { width: 390, height: 844 } },
];

describe.skipIf(!browser)('page top in view after navigation (Chromium)', () => {
  for (const size of SIZES) {
    it(size.name, async () => {
      // bypassCSP: the test's own probes are strings (the app's CSP forbids eval); the app runs as served.
      const page = await browser!.newPage({ viewport: size.viewport, bypassCSP: true });
      try {
        await page.goto(`${base}/`);
        await page.waitForSelector('main h1');
        for (const p of PATHS) {
          // Start from a scrolled page, as a person who read down and then picks another page.
          await page.evaluate('window.scrollTo(0, 600)');
          const selector = `.sidebar nav a[href="${p}"]`;
          if (!(await page.isVisible(selector)) && (await page.isVisible('.menu-button'))) await page.click('.menu-button');
          if (await page.isVisible(selector)) await page.click(selector);
          else {
            await page.click('.profile-button');
            await page.click(`.profile-menu a[href="${p}"]`);
          }
          // Rendered: the page has its data and focus has moved to its heading.
          await page.waitForFunction(`location.pathname === ${JSON.stringify(p)} && document.activeElement === document.querySelector('main h1')`);
          // Phones: the drawer has closed after navigation (and finished its slide-out).
          if (size.name === 'phone') await page.waitForFunction(`getComputedStyle(document.querySelector('.sidebar')).visibility === 'hidden'`);
          const r = await page.evaluate<{ y: number; h1Top: number; h1Bottom: number; vh: number; active: string; bar: number | null }>(
            `(() => { const h = document.querySelector('main h1').getBoundingClientRect(); const bar = document.querySelector('.mobile-bar'); return { y: window.scrollY, h1Top: h.top, h1Bottom: h.bottom, vh: innerHeight, active: document.activeElement.tagName, bar: bar && getComputedStyle(bar.parentElement).display !== 'none' ? bar.getBoundingClientRect().top : null }; })()`,
          );
          expect(r.y, p).toBe(0);
          expect(r.h1Top, p).toBeGreaterThanOrEqual(0);
          expect(r.h1Bottom, p).toBeLessThanOrEqual(r.vh);
          expect(r.active, p).toBe('H1');
          if (size.name === 'phone') expect(r.bar, p).toBe(0);
        }
        // Back restores where the previous page was scrolled to.
        await page.evaluate('window.scrollTo(0, 500)');
        const y = await page.evaluate<number>('Math.round(window.scrollY)');
        await page.click(size.name === 'phone' ? '.menu-button' : '.sidebar nav a[href="/repos"]');
        if (size.name === 'phone') await page.click('.sidebar nav a[href="/repos"]');
        await page.waitForFunction(`location.pathname === '/repos' && !!document.querySelector('main h1')`);
        await page.goBack();
        await page.waitForFunction(`location.pathname === '/findings' && Math.abs(window.scrollY - ${y}) < 2`);
      } finally {
        await page.close();
      }
    }, 60_000);
  }
});

/** The changed screens fit a phone: no sideways scrolling of the page (tables scroll inside their box). */
const PHONE_SCREENS = ['/', '/repos', '/repos/add', '/settings', '/repos/repo-github-acme-web/settings', '/repos/repo-github-acme-web', '/reports/audit'];

describe.skipIf(!browser)('phone layout of the WP-140 screens (Chromium)', () => {
  it('no horizontal overflow at 390 px, and /repos shows the running scan as a card', async () => {
    const page = await browser!.newPage({ viewport: { width: 390, height: 844 }, bypassCSP: true });
    try {
      for (const p of PHONE_SCREENS) {
        await page.goto(`${base}${p}`);
        await page.waitForSelector('main h1');
        if (p === '/repos') await page.waitForSelector('.scan-card[data-scan-target="repo-github-acme-docs"] .scan-step');
        const r = await page.evaluate<{ sw: number; w: number }>('({ sw: document.documentElement.scrollWidth, w: innerWidth })');
        expect(r.sw, p).toBeLessThanOrEqual(r.w);
      }
    } finally {
      await page.close();
    }
  }, 60_000);
});
