#!/usr/bin/env node
// Evidence-based support matrix.
//
// What we claim to support must match what we have proven. This reads the declared facts (ECOSYSTEM_INFO in
// packages/contracts/src/ecosystems.ts, READER_FIRST_ECOSYSTEMS / READER_LOCKFILES in packages/inventory, the cdxgen
// exclusions, the lockfile-edit remediator's editors) and the evidence (the golden corpus in apps/cli/test/golden), and
// writes docs/support-matrix.md: one row per ecosystem and file format, with the tier the evidence supports.
//
// Usage:
//   node tools/support-matrix.mjs            regenerate docs/support-matrix.md
//   node tools/support-matrix.mjs --check    exit 1 when docs/support-matrix.md is stale (CI)
//   options: --root <repo dir> (default: this repo), --out <file> (default: <root>/docs/support-matrix.md)
//
// Output is deterministic (table order, sorted case names, no timestamps), so --check is a plain string compare.
// Needs Node >= 22.18 (imports ecosystems.ts with built-in type stripping; ecosystems.ts has only type imports).
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const PATHS = {
  ecosystems: 'packages/contracts/src/ecosystems.ts',
  reconcile: 'packages/inventory/src/reconcile.ts',
  sources: 'packages/inventory/src/sources.ts',
  lockfileEdit: 'products/fix/src/remediators/lockfile-edit.ts',
  baseImage: 'products/fix/src/remediators/base-image.ts',
  golden: 'apps/cli/test/golden',
  goldenImages: 'apps/cli/test/golden-images',
  out: 'docs/support-matrix.md',
};

/**
 * Display catalog of file formats: a name and a sample path. An ecosystem's formats are the entries whose sample its
 * manifest/lockfile patterns match (so the patterns stay the source of truth), plus any file a golden row names.
 * An ecosystem with patterns but no matching entry is reported, so a new pattern gets a catalog entry.
 */
export const FORMAT_CATALOG = [
  { format: 'package-lock.json', sample: 'package-lock.json' },
  { format: 'npm-shrinkwrap.json', sample: 'npm-shrinkwrap.json' },
  { format: 'yarn.lock', sample: 'yarn.lock' },
  { format: 'pnpm-lock.yaml', sample: 'pnpm-lock.yaml' },
  { format: 'bun.lock', sample: 'bun.lock' },
  { format: 'bun.lockb', sample: 'bun.lockb' },
  { format: 'deno.lock', sample: 'deno.lock' },
  { format: 'package.json', sample: 'package.json' },
  { format: 'requirements*.txt / .in', sample: 'requirements-dev.txt', also: [/(^|\/)requirements[^/]*\.(txt|in)$/i, /(^|\/)requirements\/[^/]+\.(txt|in)$/i] },
  { format: 'poetry.lock', sample: 'poetry.lock' },
  { format: 'Pipfile.lock', sample: 'Pipfile.lock' },
  { format: 'pdm.lock', sample: 'pdm.lock' },
  { format: 'uv.lock', sample: 'uv.lock' },
  { format: 'pylock.toml', sample: 'pylock.toml', also: [/(^|\/)pylock(\.[^/.]+)?\.toml$/] },
  { format: 'pom.xml', sample: 'pom.xml' },
  { format: 'gradle.lockfile', sample: 'gradle.lockfile' },
  { format: 'gradle/libs.versions.toml', sample: 'gradle/libs.versions.toml' },
  { format: 'go.mod', sample: 'go.mod' },
  { format: 'Cargo.lock', sample: 'Cargo.lock' },
  { format: 'packages.lock.json', sample: 'packages.lock.json', also: [/(^|\/)packages(\.[^/]+)?\.lock\.json$/i] },
  { format: 'packages.config', sample: 'packages.config' },
  { format: '*.csproj / *.fsproj / *.vbproj', sample: 'App.csproj', also: [/\.(cs|fs|vb)proj$/i] },
  { format: 'Directory.Packages.props', sample: 'Directory.Packages.props' },
  { format: 'Gemfile.lock', sample: 'Gemfile.lock' },
  { format: 'composer.lock', sample: 'composer.lock' },
  { format: 'mix.lock', sample: 'mix.lock' },
  { format: 'cabal.project.freeze', sample: 'cabal.project.freeze', also: [/(^|\/)cabal\.project(\.[^/]+)?\.freeze$/] },
  { format: 'stack.yaml.lock', sample: 'stack.yaml.lock' },
  { format: '*.cabal', sample: 'app.cabal', also: [/\.cabal$/] },
  { format: 'renv.lock', sample: 'renv.lock' },
  { format: 'DESCRIPTION', sample: 'DESCRIPTION' },
  { format: 'packrat/packrat.lock', sample: 'packrat/packrat.lock' },
  { format: 'pubspec.lock', sample: 'pubspec.lock' },
  { format: 'Package.resolved', sample: 'Package.resolved' },
];

/** cdxgen project types (CDXGEN_EXCLUDED_TYPES) -> our ecosystem. */
const CDXGEN_TYPE_ECOSYSTEM = {
  maven: 'maven', gradle: 'maven', sbt: 'maven', clojure: 'maven', go: 'go', swift: 'swift', cocoa: 'swift',
  haskell: 'hackage', r: 'cran', dart: 'pub',
};
/** Ecosystems inventoried from container images (syft), not from repository files. */
const IMAGE_ECOSYSTEMS = new Set(['oci', 'deb', 'apk', 'rpm']);
/** OS-package ecosystems whose fix is a base-image bump (products/fix base-image remediator). */
const BASE_IMAGE_ECOSYSTEMS = new Set(['deb', 'apk', 'rpm']);

// ------------------------------------------------------------------------------------------------ source parsing

/** Regex literal source text ("/a\.b$/i") -> RegExp. */
function regexFromLiteral(lit) {
  const end = lit.lastIndexOf('/');
  return new RegExp(lit.slice(1, end), lit.slice(end + 1));
}

/** `export const READER_FIRST_ECOSYSTEMS ... = new Set([...])` -> string[]. */
export function parseReaderFirst(reconcileSrc) {
  const m = /READER_FIRST_ECOSYSTEMS[^=]*=\s*new Set\(\[([^\]]*)\]\)/.exec(reconcileSrc);
  if (!m) throw new Error('support-matrix: READER_FIRST_ECOSYSTEMS not found in reconcile.ts');
  return [...m[1].matchAll(/'([^']+)'/g)].map((x) => x[1]);
}

/** `const READER_LOCKFILES ... = { cargo: /.../, ... };` -> { eco: RegExp }. */
export function parseReaderLockfiles(reconcileSrc) {
  const m = /READER_LOCKFILES[^=]*=\s*\{([\s\S]*?)\n\};/.exec(reconcileSrc);
  if (!m) return {};
  const out = {};
  for (const line of m[1].split('\n')) {
    const lm = /^\s*(\w+):\s*(\/.*\/[a-z]*),?\s*$/.exec(line);
    if (lm) out[lm[1]] = regexFromLiteral(lm[2]);
  }
  return out;
}

/** `CDXGEN_EXCLUDED_TYPES = [...]` -> ecosystems that never use cdxgen. */
export function parseCdxgenExcluded(sourcesSrc) {
  const m = /CDXGEN_EXCLUDED_TYPES\s*=\s*\[([^\]]*)\]/.exec(sourcesSrc);
  if (!m) return [];
  return [...new Set([...m[1].matchAll(/'([^']+)'/g)].map((x) => CDXGEN_TYPE_ECOSYSTEM[x[1]]).filter(Boolean))];
}

/** LOCKFILE_EDITORS entries `{ ecosystem: 'x', matches: (p) => /re/.test(p), ... }` -> [{ ecosystem, re }]. */
export function parseLockfileEditors(src) {
  return [...src.matchAll(/ecosystem:\s*'(\w+)',\s*matches:\s*\(\w+\)\s*=>\s*(\/.*?\/[a-z]*)\.test\(/g)]
    .map((m) => ({ ecosystem: m[1], re: regexFromLiteral(m[2]) }));
}

/** One golden case: { name, componentsByEcosystem, rows: [{path, ecosystem}], fixes: [{path, ecosystem, fixed}], checkFixes }. */
export function parseGoldenCase(name, expected, caseOpts = {}) {
  const ecoByKey = new Map();
  const rows = [];
  for (const r of expected.rows ?? []) {
    const [path, ecosystem, pkg, adv] = r.split(' | ');
    rows.push({ path, ecosystem });
    ecoByKey.set(`${path} | ${pkg} | ${adv}`, ecosystem);
  }
  const fixes = [];
  for (const f of expected.fixes ?? []) {
    const [path, pkg, rest] = f.split(' | ');
    const [adv, target] = rest.split(' -> ');
    const ecosystem = ecoByKey.get(`${path} | ${pkg} | ${adv}`);
    if (!ecosystem) continue;
    fixes.push({ path, ecosystem, fixed: target !== 'none' && target !== 'no fix released' });
  }
  return { name, componentsByEcosystem: expected.componentsByEcosystem ?? {}, rows, fixes, checkFixes: caseOpts.checkFixes === true };
}

/**
 * One golden image case (apps/cli/test/golden-images): rows are "eco | pkg@ver | advisory | tier | fix". Images prove
 * OS-package inventory and matching (tier 2); distro fix availability is not a verified upgrade, so no fixes.
 */
export function parseGoldenImageCase(name, expected) {
  const rows = (expected.rows ?? []).map((r) => ({ path: '(container image)', ecosystem: r.split(' | ')[0] }));
  return { name: `image:${name}`, componentsByEcosystem: expected.componentsByEcosystem ?? {}, rows, fixes: [], checkFixes: false };
}

/** Reads everything the matrix needs from a repo checkout. */
export async function loadInputs(root) {
  const read = (p) => readFileSync(join(root, p), 'utf8');
  const { ECOSYSTEM_INFO } = await import(pathToFileURL(join(root, PATHS.ecosystems)).href);
  const reconcile = read(PATHS.reconcile);
  const goldenDir = join(root, PATHS.golden);
  const cases = existsSync(goldenDir)
    ? readdirSync(goldenDir, { withFileTypes: true }).filter((d) => d.isDirectory() && existsSync(join(goldenDir, d.name, 'expected.json')))
      .map((d) => d.name).sort()
      .map((name) => {
        const dir = join(goldenDir, name);
        const opts = existsSync(join(dir, 'case.json')) ? JSON.parse(readFileSync(join(dir, 'case.json'), 'utf8')) : {};
        return parseGoldenCase(name, JSON.parse(readFileSync(join(dir, 'expected.json'), 'utf8')), opts);
      })
    : [];
  const imagesDir = join(root, PATHS.goldenImages);
  if (existsSync(imagesDir)) {
    for (const name of readdirSync(imagesDir, { withFileTypes: true }).filter((d) => d.isDirectory() && existsSync(join(imagesDir, d.name, 'expected.json'))).map((d) => d.name).sort()) {
      cases.push(parseGoldenImageCase(name, JSON.parse(readFileSync(join(imagesDir, name, 'expected.json'), 'utf8'))));
    }
  }
  return {
    ecosystemInfo: ECOSYSTEM_INFO,
    readerFirst: parseReaderFirst(reconcile),
    readerLockfiles: parseReaderLockfiles(reconcile),
    cdxgenExcluded: existsSync(join(root, PATHS.sources)) ? parseCdxgenExcluded(read(PATHS.sources)) : [],
    lockfileEditors: existsSync(join(root, PATHS.lockfileEdit)) ? parseLockfileEditors(read(PATHS.lockfileEdit)) : [],
    baseImageBump: existsSync(join(root, PATHS.baseImage)),
    cases,
  };
}

// ------------------------------------------------------------------------------------------------ the matrix (pure)

const basename = (p) => p.slice(p.lastIndexOf('/') + 1);

/** The catalog entry a repo path belongs to; otherwise its basename as its own format. */
function formatOfPath(path) {
  for (const c of FORMAT_CATALOG) {
    const tests = c.also ?? [new RegExp(`(^|/)${c.sample.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`)];
    if (tests.some((re) => re.test(path))) return c.format;
  }
  return basename(path);
}

/**
 * Computes the matrix from loaded inputs. Pure and deterministic: ecosystems in table order, formats in catalog
 * order (then golden-only formats sorted), case names sorted.
 */
export function computeMatrix(inputs) {
  const { ecosystemInfo, readerFirst, readerLockfiles, cdxgenExcluded, lockfileEditors, baseImageBump, cases } = inputs;
  const readerFirstSet = new Set(readerFirst);
  const excludedSet = new Set(cdxgenExcluded);
  const ecosystems = [];
  const warnings = [];
  const notes = [];

  for (const [eco, info] of Object.entries(ecosystemInfo)) {
    const patterns = [info.manifests, info.lockfiles, readerLockfiles[eco]].filter(Boolean);
    const formats = new Map(); // format -> { declared: boolean }
    for (const c of FORMAT_CATALOG) {
      if (patterns.some((re) => re.test(c.sample))) formats.set(c.format, { declared: true });
    }
    if (patterns.length && formats.size === 0) {
      warnings.push(`${eco}: manifest/lockfile patterns match no FORMAT_CATALOG entry; add one to tools/support-matrix.mjs`);
    }
    const goldenFormats = new Set();
    for (const k of cases) for (const r of k.rows) if (r.ecosystem === eco) goldenFormats.add(formatOfPath(r.path));
    for (const f of [...goldenFormats].sort()) if (!formats.has(f)) formats.set(f, { declared: false });
    if (formats.size === 0) formats.set(IMAGE_ECOSYSTEMS.has(eco) ? '(container image)' : '(none)', { declared: false });

    const inventory = readerFirstSet.has(eco) ? 'reader-first'
      : excludedSet.has(eco) ? 'reader-first (no cdxgen)'
        : IMAGE_ECOSYSTEMS.has(eco) ? 'syft (image)'
          : patterns.length ? 'cdxgen + reconcile'
            : 'gap';
    const inventoryCases = cases.filter((k) => (k.componentsByEcosystem[eco] ?? 0) > 0).map((k) => k.name);

    const rows = [];
    for (const [format, { declared }] of formats) {
      const isThis = (r) => r.ecosystem === eco && formatOfPath(r.path) === format;
      const matchCases = cases.filter((k) => k.rows.some(isThis)).map((k) => k.name);
      const fixCases = cases.filter((k) => k.fixes.some((f) => f.fixed && isThis(f))).map((k) => k.name);
      const sample = FORMAT_CATALOG.find((c) => c.format === format)?.sample ?? format;
      const editor = lockfileEditors.find((e) => e.ecosystem === eco && e.re.test(sample));
      const autoPr = info.renovateManagers.length ? `Renovate (${info.renovateManagers.join(', ')})`
        : editor ? 'lockfile-edit'
          : baseImageBump && BASE_IMAGE_ECOSYSTEMS.has(eco) ? 'base-image-bump'
            : 'none';
      const tier = inventory !== 'gap' && matchCases.length && fixCases.length ? 1 : matchCases.length ? 2 : 3;
      rows.push({ format, declared, inventory, matchCases, fixCases, autoPr, tier });
    }
    const computedTier = Math.min(...rows.map((r) => r.tier));
    if (computedTier > info.supportTier) {
      const why = computedTier === 3 ? 'no golden case with findings' : 'no golden case with a verified fix (case.json checkFixes)';
      warnings.push(`${eco}: declared tier ${info.supportTier}, evidence supports tier ${computedTier} (${why})`);
    } else if (computedTier < info.supportTier) {
      notes.push(`${eco}: evidence supports tier ${computedTier}, better than declared tier ${info.supportTier}`);
    }
    for (const r of rows) if (!r.declared && r.matchCases.length && !r.format.startsWith('(')) {
      notes.push(`${eco}: golden findings attributed to ${r.format}, which no ${eco} pattern names (cdxgen/reconcile attribution)`);
    }
    ecosystems.push({ ecosystem: eco, label: info.label, declaredTier: info.supportTier, computedTier, inventory, inventoryCases, rows });
  }
  return { ecosystems, warnings, notes, cases: cases.map((k) => ({ name: k.name, checkFixes: k.checkFixes, fixRows: k.fixes.length })) };
}

// ------------------------------------------------------------------------------------------------ rendering

const list = (xs) => (xs.length ? xs.join(', ') : '—');
const cell = (s) => String(s).replace(/\|/g, '\\|');

export function renderMarkdown(m) {
  const out = [];
  out.push('# Support matrix');
  out.push('');
  out.push('> Generated by `node tools/support-matrix.mjs` from `packages/contracts/src/ecosystems.ts` (declared facts),');
  out.push('> `packages/inventory` (reader-first families, cdxgen exclusions), `products/fix` (lockfile editors) and the golden');
  out.push('> corpora `apps/cli/test/golden` and `apps/cli/test/golden-images` (evidence). Do not edit by hand; `node tools/support-matrix.mjs --check` fails when stale.');
  out.push('');
  out.push('Tiers by evidence: **1** = inventory, matching and a fix verified by a golden case; **2** = detection (matching)');
  out.push('verified by a golden case; **3** = named gap only (declared, not yet proven). "Declared" is `supportTier` in');
  out.push('`ECOSYSTEM_INFO`; the matrix never claims more than the corpus proves.');
  out.push('');
  out.push('## Summary');
  out.push('');
  out.push('| Ecosystem | Declared tier | Evidence tier | Inventory | Inventory verified (cases) |');
  out.push('|---|---|---|---|---|');
  for (const e of m.ecosystems) {
    const flag = e.computedTier > e.declaredTier ? ' ⚠' : '';
    out.push(`| ${cell(e.label)} (\`${e.ecosystem}\`) | ${e.declaredTier} | ${e.computedTier}${flag} | ${e.inventory} | ${list(e.inventoryCases)} |`);
  }
  out.push('');
  out.push('## By file format');
  out.push('');
  out.push('| Ecosystem | Format | Inventory | Matching verified | Fixes verified | Automatic PR | Tier |');
  out.push('|---|---|---|---|---|---|---|');
  for (const e of m.ecosystems) {
    for (const r of e.rows) {
      const fmt = r.format.startsWith('(') ? r.format : `\`${r.format}\`${r.declared ? '' : ' *'}`;
      out.push(`| \`${e.ecosystem}\` | ${cell(fmt)} | ${r.inventory} | ${list(r.matchCases)} | ${list(r.fixCases)} | ${cell(r.autoPr)} | ${r.tier} |`);
    }
  }
  out.push('');
  out.push('`*` = not named by the ecosystem\'s manifest/lockfile patterns; findings are attributed to it by cdxgen/reconcile.');
  out.push('');
  out.push('## Warnings: declared tier above evidence');
  out.push('');
  if (m.warnings.length) for (const w of m.warnings) out.push(`- ${w}`);
  else out.push('None.');
  out.push('');
  out.push('## Notes');
  out.push('');
  if (m.notes.length) for (const n of m.notes) out.push(`- ${n}`);
  else out.push('None.');
  out.push('');
  out.push('## Golden cases');
  out.push('');
  out.push('| Case | Fix snapshot |');
  out.push('|---|---|');
  for (const k of m.cases) out.push(`| \`${k.name}\` | ${k.checkFixes || k.fixRows ? `yes (${k.fixRows} rows)` : 'no'} |`);
  out.push('');
  return out.join('\n');
}

// ------------------------------------------------------------------------------------------------ CLI

function parseArgs(argv) {
  const opts = { check: false, root: resolve(dirname(fileURLToPath(import.meta.url)), '..'), out: undefined };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--check') opts.check = true;
    else if (a === '--root') opts.root = resolve(argv[++i]);
    else if (a === '--out') opts.out = resolve(argv[++i]);
    else throw new Error(`support-matrix: unknown argument ${a}`);
  }
  opts.out ??= join(opts.root, PATHS.out);
  return opts;
}

export async function main(argv) {
  const opts = parseArgs(argv);
  const matrix = computeMatrix(await loadInputs(opts.root));
  const md = renderMarkdown(matrix);
  for (const w of matrix.warnings) console.warn(`support-matrix: warning: ${w}`);
  const rel = relative(process.cwd(), opts.out).split('\\').join(posix.sep) || opts.out;
  if (opts.check) {
    const current = existsSync(opts.out) ? readFileSync(opts.out, 'utf8') : '';
    if (current !== md) {
      console.error(`support-matrix: ${rel} is stale; run: node tools/support-matrix.mjs`);
      return 1;
    }
    console.log(`support-matrix: ${rel} is up to date.`);
    return 0;
  }
  writeFileSync(opts.out, md);
  console.log(`support-matrix: wrote ${rel}`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (err) => { console.error(err.message); process.exitCode = 2; });
}
