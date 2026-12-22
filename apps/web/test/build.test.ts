import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { buildStaticBundle } from '../src/build.js';

const dirs: string[] = [];
afterAll(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

async function buildInto(): Promise<{ dir: string; result: Awaited<ReturnType<typeof buildStaticBundle>> }> {
  const dir = join(await mkdtemp(join(tmpdir(), 'vc-web-build-')), 'public');
  dirs.push(join(dir, '..'));
  return { dir, result: await buildStaticBundle({ outDir: dir }) };
}

describe('static bundle build', () => {
  it('produces index.html plus hashed js and css assets', async () => {
    const { dir, result } = await buildInto();
    expect(result.files).toEqual([`assets/${result.script}`, `assets/${result.styles}`, 'index.html'].sort());
    expect(result.script).toMatch(/^app-[0-9a-f]{12}\.js$/);
    expect(result.styles).toMatch(/^styles-[0-9a-f]{12}\.css$/);
    expect((await readdir(join(dir, 'assets'))).sort()).toEqual([result.script, 'fonts', result.styles].sort());
    // The website's font (Sora) and its licence travel with the app.
    expect((await readdir(join(dir, 'assets', 'fonts'))).sort()).toEqual(['OFL.txt', 'sora-latin-wght-normal.woff2']);

    const html = await readFile(join(dir, 'index.html'), 'utf8');
    expect(html).toContain(`<script type="module" src="/assets/${result.script}"></script>`);
    expect(html).toContain(`href="/assets/${result.styles}"`);
    expect(html).not.toContain('{{');
    expect(html).toContain('<div id="app">');
  });

  it('bundles a self-contained browser script: no node imports, no third-party scripts, no mock data', async () => {
    const { dir, result } = await buildInto();
    const js = await readFile(join(dir, 'assets', result.script), 'utf8');
    const html = await readFile(join(dir, 'index.html'), 'utf8');
    expect(js.length).toBeGreaterThan(1000);
    expect(js.length).toBeLessThan(272_000); // dependency-light (Assign dialog, Assigned to me and People teams ~6 KB; WP-123 action cards, filters and timeline added ~10 KB; WP-138 Exports page ~5 KB; WP-135 /free-scan page and invite preview ~5 KB; WP-139 feedback card, form and operator page ~8 KB)
    expect(js).not.toMatch(/\bimport\s*[^(]*from\s*["']/); // fully bundled
    expect(js).not.toContain('node:');
    expect(js).not.toContain('CVE-2021-44228'); // mock dataset stays out of the bundle
    expect(js).toContain('/v1');
    // Only same-origin assets: no external <script>/<link> (no tracking, no CDNs).
    expect(html).not.toMatch(/(src|href)="https?:/);
  });

  it('is reproducible: the same sources give the same hashed file names', async () => {
    const a = await buildInto();
    const b = await buildInto();
    expect(a.result.script).toBe(b.result.script);
    expect(a.result.styles).toBe(b.result.styles);
  });

  it('ships one dark theme (no light variant, no theme switch) with visible focus styles', async () => {
    const { dir, result } = await buildInto();
    const css = await readFile(join(dir, 'assets', result.styles), 'utf8');
    expect(css).toContain('color-scheme: dark');
    expect(css).not.toContain('prefers-color-scheme');
    expect(css).not.toContain('data-theme');
    expect(css).toContain(':focus-visible');
  });
});
