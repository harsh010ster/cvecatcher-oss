#!/usr/bin/env node
// Builds dist/cvecatcher.mjs: the CLI as one self-contained ESM file for plain `node` >= 22 (no workspace, no tsx).
// Usage: pnpm --filter @cvecatcher/cli bundle   [--outfile <path>]
//
// How (see entry.mjs for the runtime half):
//  * esbuild bundles build/entry.mjs -> src/main.ts and every dependency; Node built-ins stay imports.
//  * Files that locate data next to their own module (`import.meta.url`: PGlite's postgres.wasm/postgres.data, the
//    advisory-plane migrations) get each `import.meta.url` replaced by `globalThis.__vcModuleUrl("<path>")`, where
//    <path> is the module's path relative to the repo (workspace code) or to node_modules (dependencies).
//  * The data files those modules need are embedded under the same relative paths (gzip + base64) in `vc:assets`.
//  * The build fails if an expected asset is missing, if a rewritten module was not expected, or if any
//    `import.meta.url` survives outside entry.mjs: a silent miss would only show up as a broken scan.
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { build } from 'esbuild';

const here = dirname(fileURLToPath(import.meta.url));
const cliDir = resolve(here, '..');
const repoRoot = resolve(cliDir, '../..');
const outArg = process.argv.indexOf('--outfile');
const outfile = resolve(outArg > 0 ? process.argv[outArg + 1] : join(cliDir, 'dist/cvecatcher.mjs'));
const version = JSON.parse(readFileSync(join(cliDir, 'package.json'), 'utf8')).version;

/** Module path as the runtime directory mirrors it. */
function relKey(file) {
  const i = file.lastIndexOf(`${sep}node_modules${sep}`);
  const rel = i >= 0 ? file.slice(i + '/node_modules/'.length) : relative(repoRoot, file);
  return rel.split(sep).join('/');
}

// --------------------------------------------------------------- data files to embed
const requireFromCore = createRequire(join(repoRoot, 'packages/platform-core/package.json'));
const pgliteDist = dirname(requireFromCore.resolve('@electric-sql/pglite'));
const assetFiles = [join(pgliteDist, 'postgres.wasm'), join(pgliteDist, 'postgres.data')];
const migrationsDir = join(repoRoot, 'packages/advisory-plane/migrations');
for (const n of readdirSync(migrationsDir).filter((n) => n.endsWith('.sql')).sort()) assetFiles.push(join(migrationsDir, n));
if (assetFiles.length < 3) throw new Error(`no advisory-plane migrations found in ${migrationsDir}`);

const assets = {};
const hash = createHash('sha256');
for (const f of assetFiles) {
  const bytes = readFileSync(f);
  const key = relKey(f);
  hash.update(key).update('\0').update(bytes);
  assets[key] = gzipSync(bytes, { level: 9 }).toString('base64');
}
const assetsHash = `${version}-${hash.digest('hex').slice(0, 16)}`;

/** Modules whose import.meta.url must resolve into the runtime directory (their data is embedded above). */
const EXPECTED_REWRITES = [/^@electric-sql\/pglite\/dist\//, /^packages\/advisory-plane\/src\/store\/pg-store\.ts$/];
/** Rewritten too, but their data is never read by the CLI (computed path constants only). */
const HARMLESS_REWRITES = [/^packages\/[a-z-]+\/src\/.*\.ts$/, /^products\/[a-z-]+\/src\/.*\.ts$/];
const rewritten = [];

const assetsPlugin = {
  name: 'vc-assets',
  setup(b) {
    b.onResolve({ filter: /^vc:assets$/ }, () => ({ path: 'vc:assets', namespace: 'vc' }));
    b.onLoad({ filter: /.*/, namespace: 'vc' }, () => ({
      contents: `export const version = ${JSON.stringify(version)};\nexport const assetsHash = ${JSON.stringify(assetsHash)};\nexport const assets = ${JSON.stringify(assets)};\n`,
      loader: 'js',
    }));
    b.onLoad({ filter: /\.(m?js|ts)$/ }, (args) => {
      if (args.path === join(here, 'entry.mjs')) return undefined;
      const src = readFileSync(args.path, 'utf8');
      if (!src.includes('import.meta.url')) return undefined;
      const key = relKey(args.path);
      if (!EXPECTED_REWRITES.some((re) => re.test(key)) && !HARMLESS_REWRITES.some((re) => re.test(key))) {
        throw new Error(`${key} uses import.meta.url and is not known to build/bundle.mjs: decide whether its data must be embedded`);
      }
      rewritten.push(key);
      return {
        contents: src.replaceAll('import.meta.url', `globalThis.__vcModuleUrl(${JSON.stringify(key)})`),
        loader: args.path.endsWith('.ts') ? 'ts' : 'js',
        resolveDir: dirname(args.path),
      };
    });
  },
};

const started = Date.now();
const result = await build({
  entryPoints: [join(here, 'entry.mjs')],
  outfile,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  minify: true,
  legalComments: 'eof',
  metafile: true,
  logLevel: 'warning',
  banner: {
    // Bundled CommonJS dependencies call require(); ESM has none, so provide one.
    js: "#!/usr/bin/env node\nimport { createRequire as __vcCreateRequire } from 'node:module'; const require = __vcCreateRequire(import.meta.url);",
  },
  // Optional drivers platform-core imports lazily; the CLI uses PGlite only.
  external: ['pg', 'pg-native'],
  plugins: [assetsPlugin],
});

for (const re of EXPECTED_REWRITES) {
  if (!rewritten.some((k) => re.test(k))) throw new Error(`expected an import.meta.url rewrite matching ${re}, found none (PGlite or advisory-plane layout changed?)`);
}
const out = readFileSync(outfile, 'utf8');
const leftovers = out.split('import.meta.url').length - 1;
// entry.mjs has none; the banner has exactly one (createRequire).
if (leftovers !== 1) throw new Error(`${leftovers} import.meta.url left in the bundle (expected 1, the banner's createRequire)`);
for (const ext of ['pg', 'pg-native']) {
  if (new RegExp(`from\\s*"${ext}"`).test(out)) throw new Error(`the bundle statically imports ${ext}; it must stay a lazy optional import`);
}

const size = statSync(outfile).size;
console.log(`${relative(process.cwd(), outfile)}: ${(size / 1024 / 1024).toFixed(1)} MiB (${Object.keys(assets).length} embedded files, runtime ${assetsHash}) in ${Date.now() - started} ms`);
console.log(`  import.meta.url rewritten in: ${[...new Set(rewritten)].sort().join(', ')}`);
void result;
