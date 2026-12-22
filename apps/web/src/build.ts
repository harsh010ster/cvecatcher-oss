/**
 * Builds the static bundle: index.html + content-hashed app-<hash>.js and styles-<hash>.css under assets/.
 * styles-<hash>.css is static/styles.css followed by src/client/layout.css and src/client/theme.css.
 * esbuild bundles src/client/entry.ts for the browser. The repo has no build step, so main.ts runs this at startup
 * into $TMPDIR (the only writable path in the container); `pnpm --filter @cvecatcher/web build` writes ./dist.
 */
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256Hex } from '@cvecatcher/contracts';
import { build } from 'esbuild';

const PKG_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
/** The app layout stylesheet, appended to static/styles.css in the bundle. */
export const LAYOUT_CSS_PATH = join(PKG_ROOT, 'src/client/layout.css');
/** The app's look (type scale, surfaces, lists, forms), appended after layout.css so it decides how the app looks. */
export const THEME_CSS_PATH = join(PKG_ROOT, 'src/client/theme.css');
/** Font files copied to assets/fonts/ (referenced from layout.css). */
export const APP_FONT_FILES = ['sora-latin-wght-normal.woff2', 'OFL.txt'] as const;

export interface BuildOptions {
  outDir: string;
  /** Default true. */
  minify?: boolean;
}

export interface BuildResult {
  outDir: string;
  /** Paths relative to outDir, sorted. */
  files: string[];
  script: string;
  styles: string;
}

export async function buildStaticBundle(opts: BuildOptions): Promise<BuildResult> {
  const minify = opts.minify ?? true;
  const result = await build({
    entryPoints: [join(PKG_ROOT, 'src/client/entry.ts')],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    target: ['es2022'],
    minify,
    sourcemap: false,
    legalComments: 'none',
    charset: 'utf8',
    outfile: 'app.js',
    logLevel: 'silent',
  });
  const js = result.outputFiles[0]?.text;
  if (js === undefined) throw new Error('esbuild produced no output');
  // The app layout (sidebar, drawer, profile menu) lives in src/client/layout.css, after the base styles.
  const css = `${await readFile(join(PKG_ROOT, 'static/styles.css'), 'utf8')}\n${await readFile(LAYOUT_CSS_PATH, 'utf8')}\n${await readFile(THEME_CSS_PATH, 'utf8')}`;
  const template = await readFile(join(PKG_ROOT, 'static/index.html'), 'utf8');

  const script = `app-${sha256Hex(js).slice(0, 12)}.js`;
  const styles = `styles-${sha256Hex(css).slice(0, 12)}.css`;
  const html = template.replace('{{SCRIPT}}', script).replace('{{STYLES}}', styles);

  await rm(opts.outDir, { recursive: true, force: true });
  await mkdir(join(opts.outDir, 'assets'), { recursive: true });
  await writeFile(join(opts.outDir, 'assets', script), js);
  await writeFile(join(opts.outDir, 'assets', styles), css);
  await writeFile(join(opts.outDir, 'index.html'), html);
  // The typeface (Sora, SIL OFL). Not hashed:
  // the file name carries the font and its version; the licence travels with it.
  await mkdir(join(opts.outDir, 'assets', 'fonts'), { recursive: true });
  for (const f of APP_FONT_FILES) await copyFile(join(PKG_ROOT, 'src/client/fonts', f), join(opts.outDir, 'assets', 'fonts', f));
  return { outDir: opts.outDir, files: [`assets/${script}`, `assets/${styles}`, 'index.html'].sort(), script, styles };
}
