// Entry point of the published bundle (dist/cvecatcher.mjs). Not used when running from the repo (src/main.ts).
//
// The bundle is one file. PGlite's WebAssembly build and the advisory-plane SQL migrations are files that the code
// locates relative to its own module (`new URL(..., import.meta.url)`), so build/bundle.mjs embeds them (gzip +
// base64) and rewrites each `import.meta.url` to `globalThis.__vcModuleUrl("<original path>")`. Before a scan, the
// embedded files are written once to a runtime directory that mirrors those original paths:
//   $CVECATCHER_RUNTIME_DIR, else ${XDG_CACHE_HOME:-~/.cache}/cvecatcher/runtime/<content hash>
// A `.complete` marker makes later runs skip the extraction; a different bundle version uses a different directory.
import { existsSync, mkdirSync, renameSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { assets, assetsHash, version } from 'vc:assets';

const argv = process.argv.slice(2);
if (argv[0] === '--version' || argv[0] === '-v') {
  console.log(version);
  process.exit(0);
}

const cacheBase = () => process.env.XDG_CACHE_HOME || join(homedir(), '.cache');
let runtimeDir = process.env.CVECATCHER_RUNTIME_DIR || join(cacheBase(), 'cvecatcher', 'runtime', assetsHash);
globalThis.__vcModuleUrl = (rel) => pathToFileURL(join(runtimeDir, rel)).href;

function extractTo(dir) {
  if (existsSync(join(dir, '.complete'))) return;
  for (const [rel, b64] of Object.entries(assets)) {
    const file = join(dir, rel);
    mkdirSync(dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, gunzipSync(Buffer.from(b64, 'base64')));
    renameSync(tmp, file); // atomic: a concurrent run never reads a half-written file
  }
  writeFileSync(join(dir, '.complete'), `${assetsHash}\n`);
}

function ensureRuntime() {
  try {
    extractTo(runtimeDir);
  } catch (e) {
    if (process.env.CVECATCHER_RUNTIME_DIR) throw e; // an explicit directory must work
    // Home not writable (some CI / container users): fall back to the temp directory.
    runtimeDir = join(tmpdir(), `cvecatcher-runtime-${assetsHash}`);
    extractTo(runtimeDir);
  }
}

const help = argv.includes('--help') || argv.includes('-h');
if (argv[0] === 'scan' && !help) {
  ensureRuntime();
  // CVECATCHER_DB_DIR: default for --db (the Docker image points it at its cache volume).
  if (process.env.CVECATCHER_DB_DIR && !argv.some((a) => a === '--db' || a.startsWith('--db='))) {
    process.argv.push('--db', process.env.CVECATCHER_DB_DIR);
  }
}

await import('../src/main.ts');
