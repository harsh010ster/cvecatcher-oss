#!/usr/bin/env node
// Hermetic checks for deploy/docker (no Docker, no network).
//   node deploy/docker/tests/check-dockerfiles.mjs
// - every tool version in TOOLS.md matches the worker.Dockerfile ARG (and vice versa)
// - cdxgen/syft: TOOLS.md (source of truth) = packages/inventory/src/versions.ts = every Dockerfile ARG
// - every downloaded binary has a 64-hex sha256 ARG for amd64 and arm64, and is verified
// - all images: final stage runs as numeric non-root USER, uses tini, declares /tmp volume,
//   pins base images by exact version, never uses `latest`, never curl|sh
// - Node version matches across images; pnpm matches root package.json packageManager
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dockerDir = join(here, '..');
const repoRoot = join(dockerDir, '..', '..');
const errors = [];
const fail = (msg) => errors.push(msg);

const read = (p) => readFileSync(p, 'utf8');
const argsOf = (src) => {
  const out = new Map();
  for (const m of src.matchAll(/^ARG\s+([A-Z0-9_]+)=(\S+)\s*$/gm)) out.set(m[1], m[2]);
  return out;
};
const finalStage = (src) => {
  const idx = [...src.matchAll(/^FROM\s/gm)].map((m) => m.index);
  return src.slice(idx[idx.length - 1]);
};

const images = ['worker', 'api', 'webhook-bridge', 'web', 'cli'];
const nodeVersions = new Set();
const rootPkg = JSON.parse(read(join(repoRoot, 'package.json')));
const pnpmPinned = String(rootPkg.packageManager ?? '').replace(/^pnpm@/, '');

for (const name of images) {
  const file = join(dockerDir, `${name}.Dockerfile`);
  if (!existsSync(file)) { fail(`${name}.Dockerfile missing`); continue; }
  if (!existsSync(`${file}.dockerignore`)) fail(`${name}.Dockerfile.dockerignore missing`);
  const src = read(file);
  const args = argsOf(src);
  const last = finalStage(src);

  if (!/^USER\s+10001:10001\s*$/m.test(last)) fail(`${name}: final stage must run as USER 10001:10001`);
  if (/^USER\s+(root|0)\b/m.test(last)) fail(`${name}: final stage switches to root`);
  if (!/ENTRYPOINT\s+\["\/usr\/bin\/tini",\s*"--"/.test(last)) fail(`${name}: ENTRYPOINT must start with tini`);
  if (!/^VOLUME\s+\[.*"\/tmp".*\]/m.test(last)) fail(`${name}: final stage must declare /tmp as a VOLUME (read-only root FS)`);
  if (!src.includes(`@cvecatcher/${name}`)) fail(`${name}: does not deploy @cvecatcher/${name}`);
  if (/:latest\b/.test(src)) fail(`${name}: uses a :latest tag`);
  if (/curl[^\n|]*\|\s*(ba)?sh/.test(src)) fail(`${name}: pipes curl into a shell`);
  for (const m of src.matchAll(/^FROM\s+(\S+)/gm)) {
    const ref = m[1];
    if (/^[a-z0-9_-]+$/.test(ref)) continue; // reference to an earlier stage
    if (!ref.includes(':') && !ref.includes('@sha256:')) fail(`${name}: base image "${ref}" is not pinned`);
  }
  const node = args.get('NODE_VERSION');
  if (!node || !/^22\.\d+\.\d+$/.test(node)) fail(`${name}: NODE_VERSION must be an exact 22.x.y (got ${node})`);
  nodeVersions.add(node);
  if (args.get('PNPM_VERSION') !== pnpmPinned) fail(`${name}: PNPM_VERSION ${args.get('PNPM_VERSION')} != root packageManager ${pnpmPinned}`);
  if (!args.get('TSX_VERSION')) fail(`${name}: TSX_VERSION not pinned`);
}
if (nodeVersions.size > 1) fail(`images disagree on NODE_VERSION: ${[...nodeVersions].join(', ')}`);

// ---- worker tools vs TOOLS.md
const worker = read(join(dockerDir, 'worker.Dockerfile'));
const wargs = argsOf(worker);
const tools = read(join(dockerDir, 'TOOLS.md'));
const tableRows = new Map();
for (const m of tools.matchAll(/^\|\s*([^|]+?)\s*\|\s*([0-9][0-9A-Za-z.+-]*)\s*\|\s*`([A-Z0-9_]+)`\s*\|/gm)) tableRows.set(m[3], { tool: m[1], version: m[2] });

const requiredToolArgs = ['SYFT_VERSION', 'CDXGEN_VERSION', 'OSV_SCANNER_VERSION', 'GOVULNCHECK_VERSION', 'GITLEAKS_VERSION', 'RENOVATE_VERSION'];
for (const a of requiredToolArgs) {
  const v = wargs.get(a);
  if (!v) { fail(`worker: ARG ${a} missing`); continue; }
  if (!/^\d+\.\d+\.\d+$/.test(v)) fail(`worker: ${a}=${v} is not an exact x.y.z version`);
  if (!tableRows.has(a)) fail(`TOOLS.md: no row for ${a}`);
}
for (const [arg, row] of tableRows) {
  const v = wargs.get(arg) ?? argsOf(read(join(dockerDir, 'api.Dockerfile'))).get(arg);
  if (v !== row.version) fail(`TOOLS.md says ${row.tool} ${row.version} but Dockerfile ARG ${arg}=${v}`);
}

// ---- WP-95: TOOLS.md is the one source of truth for the SBOM tools. The code that names them (inventory
// versions.ts: the generator version, the install hint) and every Dockerfile that installs them must agree with it.
const versionsTs = read(join(repoRoot, 'packages', 'inventory', 'src', 'versions.ts'));
for (const arg of ['CDXGEN_VERSION', 'SYFT_VERSION']) {
  const row = tableRows.get(arg);
  const code = new RegExp(`export const ${arg} = '([^']+)'`).exec(versionsTs)?.[1];
  if (!code) fail(`packages/inventory/src/versions.ts: ${arg} not found`);
  else if (row && code !== row.version) fail(`packages/inventory/src/versions.ts ${arg}=${code} but TOOLS.md says ${row.tool} ${row.version}`);
  for (const name of images) {
    const file = join(dockerDir, `${name}.Dockerfile`);
    if (!existsSync(file)) continue;
    const v = argsOf(read(file)).get(arg);
    if (v !== undefined && row && v !== row.version) fail(`${name}.Dockerfile ARG ${arg}=${v} but TOOLS.md says ${row.tool} ${row.version}`);
  }
}

for (const bin of ['SYFT', 'OSV_SCANNER', 'GITLEAKS']) {
  for (const arch of ['AMD64', 'ARM64']) {
    const k = `${bin}_SHA256_${arch}`;
    const v = wargs.get(k);
    if (!v || !/^[0-9a-f]{64}$/.test(v)) fail(`worker: ${k} must be a 64-char hex sha256`);
  }
}
const shaChecks = (worker.match(/sha256sum -c -/g) ?? []).length;
if (shaChecks < 3) fail(`worker: expected >= 3 sha256sum verifications, found ${shaChecks}`);
for (const p of ['/work', '/tmp']) if (!new RegExp(`VOLUME\\s+\\[[^\\]]*"${p}"`).test(finalStage(worker))) fail(`worker: ${p} must be a VOLUME`);
for (const env of ['HOME=/work/home', 'GOCACHE=/work/', 'npm_config_cache=/work/', 'RENOVATE_BASE_DIR=/work/', 'XDG_CACHE_HOME=/work/']) {
  if (!worker.includes(env)) fail(`worker: expected ENV ${env}... so tools never write to the root FS`);
}
for (const bin of ['syft', 'cdxgen', 'osv-scanner', 'govulncheck', 'gitleaks', 'renovate']) {
  if (!new RegExp(`\\b${bin}\\b`).test(finalStage(worker))) fail(`worker: final stage does not install ${bin}`);
}

if (errors.length) {
  console.error(`deploy/docker checks FAILED (${errors.length}):\n  - ${errors.join('\n  - ')}`);
  process.exit(1);
}
console.log(`deploy/docker checks OK: ${images.length} Dockerfiles, ${tableRows.size} pinned versions match TOOLS.md`);
