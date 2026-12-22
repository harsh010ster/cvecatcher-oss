/**
 * Screenshots of the main signed-in screens against the mock API (desktop and phone).
 *   pnpm --filter @cvecatcher/web exec tsx test/__screens__/shoot.mts <out-dir>
 * Needs Playwright with Chromium (the dev container has it). Not part of the test run.
 */
import { createRequire } from 'node:module';
import { mkdir, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { AddressInfo } from 'node:net';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { MockApiClient, createMockUpstream } from '../../src/api/mock.js';
import { buildStaticBundle } from '../../src/build.js';
import { LAUNCH_FLAGS } from '../../src/client/flags.js';
import { createWebServer } from '../../src/server.js';

const outDir = resolve(process.argv[2] ?? 'test/__screens__/out');
await mkdir(outDir, { recursive: true });
const pub = join(await mkdtemp(join(tmpdir(), 'vc-web-shoot-')), 'public');
await buildStaticBundle({ outDir: pub, minify: false });

async function serve(api: MockApiClient) {
  const server = createWebServer({ staticDir: () => pub, upstream: createMockUpstream(api), logger: new RecordingLogger(), siteOrigins: [], siteUrl: 'https://example.com' });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return { base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close: () => new Promise((r) => server.close(r)) };
}

// The default setup, as a platform admin so the admin pages show too.
const demo = () => new MockApiClient({ world: 'demo', products: ['detect', 'watch', 'fix'], roles: ['tenant-admin', 'platform-admin'], history: true, scanMs: 600_000, flags: LAUNCH_FLAGS, maxWatchedRepos: 10 });
const scanning = demo();
await scanning.addRepos([{ connectionId: 'conn-github-acme', fullName: 'acme/docs', environment: 'prod', internetFacing: false }]);
const fresh = new MockApiClient({ world: 'new', products: ['detect', 'watch'], flags: LAUNCH_FLAGS, maxWatchedRepos: 10 });

const SHOTS: { name: string; api: MockApiClient; path: string; wait?: string }[] = [
  { name: '1-report', api: demo(), path: '/' },
  { name: '1b-findings', api: demo(), path: '/findings' },
  { name: '2-repositories', api: scanning, path: '/repos' },
  { name: '3-add-repository', api: demo(), path: '/repos/add' },
  { name: '4-repository-report', api: demo(), path: '/repos' , wait: 'first-report' },
  { name: '5-settings', api: demo(), path: '/settings' },
  { name: '6-first-visit', api: fresh, path: '/' },
  { name: '7-admin', api: demo(), path: '/admin/flags' },
];
const SIZES = [
  { tag: 'desktop', width: 1366, height: 900 },
  { tag: 'phone', width: 390, height: 844 },
];

const pw = createRequire(import.meta.url)('playwright') as typeof import('playwright');
const browser = await pw.chromium.launch();
for (const shot of SHOTS) {
  const s = await serve(shot.api);
  for (const size of SIZES) {
    const page = await browser.newPage({ viewport: { width: size.width, height: size.height }, deviceScaleFactor: 2, reducedMotion: 'reduce' });
    await page.goto(s.base + shot.path);
    await page.waitForSelector('main h1');
    if (shot.wait === 'first-report') {
      await page.click('main a[aria-label="Report for acme/payments"]');
      await page.waitForFunction('location.pathname.split("/").length > 2 && !!document.querySelector("main h1")');
    }
    await page.waitForTimeout(600);
    await page.screenshot({ path: join(outDir, `${shot.name}-${size.tag}.png`), fullPage: true });
    await page.close();
  }
  await s.close();
}
await browser.close();
process.stdout.write(`screens written to ${outDir}\n`);
