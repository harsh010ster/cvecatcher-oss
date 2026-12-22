#!/usr/bin/env node
// Guard for exact turbo test hashes.
//
// A package's `test` hash covers its own files, its workspace dependencies' files (through the `transit` task) and the
// paths its package-level turbo.json declares. A test that reads anything else (a golden corpus in another app, a
// migration, policy/, deploy/, tools/) would keep a stale cache entry after that file changes, and a broken change
// would pass. This script finds those reads and fails when one is not covered.
//
// How: for every workspace package it starts at the files vitest loads (test files, vitest config) and follows every
// relative import, `new URL(.., import.meta.url)` and path built with join/resolve from the file's own directory
// (`__dirname`, `import.meta.dirname`, `dirname(fileURLToPath(import.meta.url))`, constants and constants imported from
// other files). Every path that lands outside the package must be in one of:
//   - the package itself, a workspace dependency (transitive), or node_modules / a gitignored path; a dependency covers
//     its files minus those its turbo.json `tasks.transit.inputs` exclude ("!test/**": apps/cli keeps its golden
//     corpus out of its dependents' hashes), so a dependent that reads an excluded file must declare it;
//   - a root `globalDependencies` file;
//   - the package's own turbo.json `tasks.test.inputs` ("$TURBO_ROOT$/<path>/**");
//   - a dependency's turbo.json `tasks.transit.inputs` (for paths that the dependency's own src reads at runtime, so
//     every dependent inherits them).
// A dependency's src (its package.json `exports`) is checked the same way against its `transit` inputs.
// A bare import of a workspace package that is not a dependency is followed into that package's exports, and then
// the lockfile must be an input too (turbo hashes only the package's own external dependencies).
//
// Usage: node tools/check-test-inputs.mjs [--root <dir>] [--list]
//   --list prints every out-of-package path each package reads, covered or not.
// Exit 0: all covered. Exit 1: uncovered reads (listed with the file that reads them and a turbo.json line to add).
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';
import { globToRegExp } from './glob.mjs';

const CODE_EXT = /\.(?:[cm]?[jt]sx?)$/;
const TEST_FILE = /\.(?:test|spec|bench)\.[cm]?[jt]sx?$/;
const VITEST_CONFIG = /^vitest\.(?:config|workspace)\.[cm]?[jt]s$/;
const SKIP_DIRS = new Set(['node_modules', '.git', '.turbo', 'dist', 'coverage']);

// ---------------------------------------------------------------------------------------------------------------------
// Workspace

function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

/** Workspace packages from pnpm-workspace.yaml ("dir/*" globs only, which is all this repo uses). */
export function loadWorkspace(root) {
  const yaml = readFileSync(join(root, 'pnpm-workspace.yaml'), 'utf8');
  const globs = [];
  let inPackages = false;
  for (const line of yaml.split('\n')) {
    if (/^packages:\s*$/.test(line)) { inPackages = true; continue; }
    if (inPackages) {
      const m = line.match(/^\s+-\s+["']?([^"'#]+?)["']?\s*$/);
      if (m) globs.push(m[1]);
      else if (/^\S/.test(line)) inPackages = false;
    }
  }
  const pkgs = new Map(); // name -> { name, dir (abs), rel, deps: Set<name>, pkg }
  for (const g of globs) {
    const base = g.replace(/\/\*$/, '');
    const abs = join(root, base);
    if (!existsSync(abs)) continue;
    const dirs = g.endsWith('/*') ? readdirSync(abs).map((d) => join(abs, d)) : [abs];
    for (const dir of dirs) {
      const pj = join(dir, 'package.json');
      if (!existsSync(pj)) continue;
      const pkg = readJson(pj);
      const all = { ...pkg.dependencies, ...pkg.devDependencies, ...pkg.peerDependencies, ...pkg.optionalDependencies };
      pkgs.set(pkg.name, { name: pkg.name, dir, rel: relative(root, dir), pkg, deps: new Set(Object.keys(all)) });
    }
  }
  for (const p of pkgs.values()) p.deps = new Set([...p.deps].filter((d) => pkgs.has(d)));
  return pkgs;
}

function transitiveDeps(pkgs, name, seen = new Set()) {
  for (const d of pkgs.get(name).deps) {
    if (seen.has(d)) continue;
    seen.add(d);
    transitiveDeps(pkgs, d, seen);
  }
  return seen;
}

/** Package-relative negated globs ("!test/**") a package declares for a task, as RegExps. */
export function excludedInputs(pkgDir, task) {
  const f = join(pkgDir, 'turbo.json');
  if (!existsSync(f)) return [];
  return (readJson(f).tasks?.[task]?.inputs ?? []).filter((i) => i.startsWith('!')).map((i) => globToRegExp(i.slice(1)));
}

/** Root-relative globs a package declares for a task in its turbo.json ("$TURBO_ROOT$/x/**" entries only). */
export function declaredInputs(root, pkgDir, task) {
  const f = join(pkgDir, 'turbo.json');
  if (!existsSync(f)) return [];
  const inputs = readJson(f).tasks?.[task]?.inputs ?? [];
  return inputs
    .filter((i) => i.startsWith('$TURBO_ROOT$/'))
    .map((i) => i.slice('$TURBO_ROOT$/'.length));
}

// ---------------------------------------------------------------------------------------------------------------------
// Static evaluation of path expressions

function resolveCodeFile(p) {
  const cands = [p];
  const noExt = p.replace(/\.[cm]?js$/, '');
  if (noExt !== p) cands.push(`${noExt}.ts`, `${noExt}.tsx`, `${noExt}.mts`, `${noExt}.cts`);
  cands.push(`${p}.ts`, `${p}.tsx`, `${p}.mts`, `${p}.js`, `${p}.mjs`, join(p, 'index.ts'), join(p, 'index.js'));
  for (const c of cands) {
    try { if (statSync(c).isFile() && CODE_EXT.test(c)) return c; } catch { /* not there */ }
  }
  return undefined;
}

const sourceCache = new Map();
function parse(file) {
  let sf = sourceCache.get(file);
  if (!sf) {
    sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true,
      file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
    sourceCache.set(file, sf);
  }
  return sf;
}

function calleeName(expr) {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text;
  return undefined;
}

/** Per-file evaluation context: constants and imports. */
class FileCtx {
  constructor(file, pkgDir) {
    this.file = file;
    this.dir = dirname(file);
    this.pkgDir = pkgDir;
    this.sf = parse(file);
    this.consts = new Map(); // name -> initializer node (first declaration wins)
    this.imports = new Map(); // local name -> { from: abs file, name }
    const visit = (n) => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && !this.consts.has(n.name.text)) {
        this.consts.set(n.name.text, n.initializer);
      }
      if (ts.isFunctionDeclaration(n) && n.name && n.body && !this.consts.has(n.name.text)) this.consts.set(n.name.text, n);
      if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier) && n.moduleSpecifier.text.startsWith('.')) {
        const from = resolveCodeFile(resolve(this.dir, n.moduleSpecifier.text));
        const nb = n.importClause?.namedBindings;
        if (from && nb && ts.isNamedImports(nb)) {
          for (const el of nb.elements) this.imports.set(el.name.text, { from, name: (el.propertyName ?? el.name).text });
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(this.sf);
    this.evaluating = new Set();
  }
}

const ctxCache = new Map();
function ctxFor(file, pkgDir) {
  const key = `${pkgDir}\0${file}`;
  let c = ctxCache.get(key);
  if (!c) { c = new FileCtx(file, pkgDir); ctxCache.set(key, c); }
  return c;
}

/** A function (declaration, arrow or function expression) bound to a name in the file or imported into it. */
function lookupFunction(name, ctx) {
  const asFn = (n) => (n && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n)) ? n : undefined);
  const local = asFn(ctx.consts.get(name));
  if (local) return { node: local, ctx };
  const imp = ctx.imports.get(name);
  if (imp) {
    const other = ctxFor(imp.from, ctx.pkgDir);
    const f = asFn(other.consts.get(imp.name));
    if (f) return { node: f, ctx: other };
  }
  return undefined;
}

/** Evaluates an expression to a string (a path, a file URL or a plain string), or undefined when it cannot. */
function evaluate(node, ctx, scope = new Map()) {
  if (!node) return undefined;
  const ev = (n) => evaluate(n, ctx, scope);
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node)
    || ts.isSatisfiesExpression?.(node) || ts.isTypeAssertionExpression(node)) return ev(node.expression);
  if (ts.isTemplateExpression(node)) {
    let s = node.head.text;
    for (const span of node.templateSpans) {
      const v = ev(span.expression);
      if (v === undefined) return undefined;
      s += v + span.literal.text;
    }
    return s;
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const a = ev(node.left);
    const b = ev(node.right);
    return a !== undefined && b !== undefined ? a + b : undefined;
  }
  if (ts.isBinaryExpression(node) && (node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
    || node.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
    // `process.env.X ?? join(here, '..')`: the default is what tests read unless overridden.
    return ev(node.right) ?? ev(node.left);
  }
  if (ts.isIdentifier(node)) {
    if (node.text === '__dirname') return ctx.dir;
    if (node.text === '__filename') return ctx.file;
    const name = node.text;
    if (scope.has(name)) return scope.get(name);
    if (ctx.consts.has(name) && !ctx.evaluating.has(name)) {
      ctx.evaluating.add(name);
      try { return evaluate(ctx.consts.get(name), ctx); } finally { ctx.evaluating.delete(name); }
    }
    const imp = ctx.imports.get(name);
    if (imp) {
      const other = ctxFor(imp.from, ctx.pkgDir);
      if (other.consts.has(imp.name) && !other.evaluating.has(imp.name)) {
        other.evaluating.add(imp.name);
        try { return evaluate(other.consts.get(imp.name), other); } finally { other.evaluating.delete(imp.name); }
      }
    }
    return undefined;
  }
  if (ts.isPropertyAccessExpression(node)) {
    const t = node.expression;
    if (ts.isMetaProperty(t) && t.keywordToken === ts.SyntaxKind.ImportKeyword) {
      if (node.name.text === 'url') return pathToFileURL(ctx.file).href;
      if (node.name.text === 'dirname') return ctx.dir;
      if (node.name.text === 'filename') return ctx.file;
    }
    if (node.name.text === 'pathname' || node.name.text === 'href') {
      const v = ev(t);
      if (v?.startsWith('file:')) return node.name.text === 'pathname' ? fileURLToPath(v) : v;
    }
    return undefined;
  }
  if (ts.isNewExpression(node) && calleeName(node.expression) === 'URL' && node.arguments?.length === 2) {
    const spec = ev(node.arguments[0]);
    const base = ev(node.arguments[1]);
    if (spec !== undefined && base?.startsWith('file:')) return new URL(spec, base).href;
    return undefined;
  }
  if (ts.isCallExpression(node)) {
    const name = calleeName(node.expression);
    const args = node.arguments;
    if (name === 'cwd' && args.length === 0) return ctx.pkgDir; // vitest runs in the package directory
    if (name === 'fileURLToPath' && args.length >= 1) {
      const v = ev(args[0]);
      return v?.startsWith('file:') ? fileURLToPath(v) : undefined;
    }
    if (name === 'pathToFileURL' && args.length === 1) {
      const v = ev(args[0]);
      return v !== undefined && isAbsolute(v) ? pathToFileURL(v).href : undefined;
    }
    if (name === 'dirname' && args.length === 1) {
      const v = ev(args[0]);
      return v !== undefined && isAbsolute(v) ? dirname(v) : undefined;
    }
    if (ts.isIdentifier(node.expression) && !['join', 'resolve'].includes(name)) {
      // A small local helper such as `const dir = (p: string) => join(ROOT, p)`: inline it with the evaluated args.
      const fn = lookupFunction(name, ctx);
      if (fn && !fn.ctx.evaluating.has(`${name}()`)) {
        const inner = new Map();
        fn.node.parameters.forEach((prm, i) => {
          if (!ts.isIdentifier(prm.name)) return;
          const v = args[i] ? ev(args[i]) : prm.initializer ? evaluate(prm.initializer, fn.ctx) : undefined;
          if (v !== undefined) inner.set(prm.name.text, v);
        });
        const body = fn.node.body;
        let expr;
        if (body && !ts.isBlock(body)) expr = body;
        else if (body) {
          const rets = body.statements.filter(ts.isReturnStatement);
          if (rets.length === 1) expr = rets[0].expression;
        }
        if (expr) {
          fn.ctx.evaluating.add(`${name}()`);
          try { return evaluate(expr, fn.ctx, inner); } finally { fn.ctx.evaluating.delete(`${name}()`); }
        }
      }
      return undefined;
    }
    if ((name === 'join' || name === 'resolve') && args.length >= 1 && !args.some(ts.isSpreadElement)) {
      // Evaluate left to right and keep the longest evaluable prefix: join(ROOT, 'apps/cli/test/golden', name) still
      // tells us the read is under apps/cli/test/golden.
      const parts = [];
      for (const a of args) {
        const v = ev(a);
        if (v === undefined) break;
        parts.push(v);
      }
      if (parts.length === 0) return undefined;
      if (name === 'resolve') return resolve(ctx.pkgDir, ...parts);
      const j = join(...parts);
      return isAbsolute(j) ? j : undefined;
    }
    return undefined;
  }
  return undefined;
}

// ---------------------------------------------------------------------------------------------------------------------
// Reference collection

/**
 * References made by one file: absolute paths (`paths`), code files it loads (`code`, followed transitively), and bare
 * workspace imports (`bare`). Strings that only name an ancestor directory (a repo-root constant) are dropped.
 */
function collectRefs(file, pkgDir) {
  const ctx = ctxFor(file, pkgDir);
  const out = { paths: new Set(), code: new Set(), bare: new Set() };
  const addPath = (p) => {
    if (!p || !isAbsolute(p)) return;
    p = resolve(p);
    const code = resolveCodeFile(p);
    if (code) out.code.add(code);
    out.paths.add(p);
  };
  const addSpecifier = (spec, base) => {
    if (spec.startsWith('.')) {
      const abs = resolve(base, spec);
      const code = resolveCodeFile(abs);
      if (code) out.code.add(code);
      out.paths.add(code ?? abs);
    } else if (!spec.startsWith('node:')) {
      const m = spec.match(/^(@[^/]+\/[^/]+|[^@/][^/]*)/);
      if (m) out.bare.add(m[1]);
    }
  };
  const visit = (n) => {
    if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
      if (!(ts.isImportDeclaration(n) && n.importClause?.isTypeOnly) && !(ts.isExportDeclaration(n) && n.isTypeOnly)) {
        addSpecifier(n.moduleSpecifier.text, ctx.dir);
      }
    } else if (ts.isCallExpression(n)) {
      const name = n.expression.kind === ts.SyntaxKind.ImportKeyword ? 'import' : calleeName(n.expression);
      const a0 = n.arguments[0];
      if (['import', 'require', 'mock', 'doMock', 'importActual', 'unmock'].includes(name) && a0) {
        const v = evaluate(a0, ctx);
        if (v !== undefined) {
          if (v.startsWith('file:')) addPath(fileURLToPath(v));
          else if (isAbsolute(v)) addPath(v);
          else addSpecifier(v, ctx.dir);
        }
      } else {
        const v = evaluate(n, ctx);
        if (v !== undefined) addPath(v.startsWith('file:') ? fileURLToPath(v) : v);
      }
    } else if (ts.isNewExpression(n)) {
      const v = evaluate(n, ctx);
      if (v?.startsWith('file:')) addPath(fileURLToPath(v));
    } else if ((ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && /^\.\.?\//.test(n.text)
      && !/^(\.\.?\/)+$/.test(n.text)
      && !ts.isImportDeclaration(n.parent) && !ts.isExportDeclaration(n.parent)) {
      // A loose relative string ('../../deploy/x.yaml', a vitest setupFiles entry): try the file's directory, and for
      // config files also the package directory (vitest resolves those from its root).
      for (const base of new Set([ctx.dir, pkgDir])) {
        const abs = resolve(base, n.text);
        if (existsSync(abs) || resolveCodeFile(abs)) { addPath(resolveCodeFile(abs) ?? abs); break; }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(ctx.sf);
  return out;
}

function walk(dir, files = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(e.name)) continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (existsSync(join(p, 'package.json')) && p !== dir) {
        // A nested project (a golden corpus repo, a fixture) is data, not suite code.
        const rel = p.split(sep);
        if (rel.includes('test') || rel.includes('fixtures')) continue;
      }
      walk(p, files);
    } else files.push(p);
  }
  return files;
}

/** Files vitest loads directly for a package: its test files and vitest config. */
function testRoots(pkgDir) {
  const roots = [];
  for (const f of walk(pkgDir)) {
    const base = f.slice(f.lastIndexOf(sep) + 1);
    if (TEST_FILE.test(base) || (dirname(f) === pkgDir && VITEST_CONFIG.test(base))) roots.push(f);
  }
  return roots;
}

/** Entry files a dependent loads from a package: its package.json `exports` (and `main`). */
function exportRoots(p) {
  const targets = [];
  const add = (v) => {
    if (typeof v === 'string') targets.push(v);
    else if (v && typeof v === 'object') Object.values(v).forEach(add);
  };
  add(p.pkg.exports);
  add(p.pkg.main);
  return targets.map((t) => resolveCodeFile(resolve(p.dir, t))).filter(Boolean);
}

/** Follows code references from the roots and returns every reference with the file that made it. */
function closure(roots, pkgDir, followBare = () => []) {
  const seen = new Set();
  const queue = [...roots];
  const refs = []; // { from, path } | { from, bare }
  while (queue.length) {
    const f = queue.pop();
    if (seen.has(f)) continue;
    seen.add(f);
    if (f.split(sep).includes('node_modules')) continue;
    let r;
    try { r = collectRefs(f, pkgDir); } catch { continue; }
    for (const p of r.paths) refs.push({ from: f, path: p });
    for (const b of r.bare) {
      refs.push({ from: f, bare: b });
      for (const c of followBare(b)) {
        refs.push({ from: f, path: c });
        if (!seen.has(c)) queue.push(c);
      }
    }
    for (const c of r.code) if (!seen.has(c)) queue.push(c);
  }
  return refs;
}

// ---------------------------------------------------------------------------------------------------------------------
// Coverage

/**
 * Paths the static scan sees but no test reads. Each entry needs a reason a reviewer can check; keep this list short.
 */
const KNOWN_UNREAD = [
];

function gitIgnored(root, rels) {
  if (rels.length === 0) return new Set();
  const r = spawnSync('git', ['check-ignore', '--stdin'], { cwd: root, input: rels.join('\n'), encoding: 'utf8' });
  if (r.status !== 0 && r.status !== 1) return new Set(); // not a git repo: nothing is ignored
  return new Set(r.stdout.split('\n').filter(Boolean));
}

const within = (p, dir) => p === dir || p.startsWith(dir + sep);
/** allowed: [{ dir, exclude: RegExp[] }] where exclude matches paths relative to dir. */
const inAllowed = (abs, allowed) => allowed.some(({ dir, exclude }) => {
  if (!within(abs, dir)) return false;
  const rel = relative(dir, abs).split(sep).join('/');
  return !exclude.some((re) => re.test(rel) || re.test(`${rel}/x`));
});
const globCovers = (globs, rel) => globs.some((g) => {
  const re = globToRegExp(g);
  return re.test(rel) || re.test(`${rel}/x`);
});

/** Suggested turbo.json input for an uncovered path: the top two or three segments, as a directory glob. */
export function suggestGlob(rel, isDir) {
  const segs = rel.split('/');
  if (!isDir && segs.length === 1) return rel;
  const keep = segs[0] === 'apps' || segs[0] === 'packages' || segs[0] === 'products' ? Math.min(segs.length, 4) : Math.min(segs.length, 2);
  const dirSegs = isDir ? segs.slice(0, keep) : segs.slice(0, Math.min(keep, segs.length - 1));
  return dirSegs.length ? `${dirSegs.join('/')}/**` : rel;
}

/**
 * Checks every workspace package. Returns { violations: [{ pkg, task, rel, from, suggest }], listing: Map<pkg, Set<rel>> }.
 */
export function check(root) {
  root = resolve(root);
  const pkgs = loadWorkspace(root);
  const globals = readJson(join(root, 'turbo.json')).globalDependencies ?? [];
  const violations = [];
  const listing = new Map();

  const evaluateRefs = (p, task, refs, allowedDirs, globs) => {
    const outside = [];
    for (const r of refs) {
      if (r.bare) continue; // a workspace package that is not a dependency: followed into its exports by closure()
      const abs = r.path;
      if (!within(abs, root) || abs === root) continue; // outside the repo (tmp dirs, absolute system paths)
      if (within(p.dir, abs)) continue; // an ancestor directory: a base constant such as REPO_ROOT, not a read
      if (abs.split(sep).includes('node_modules')) continue;
      if (inAllowed(abs, allowedDirs.slice(0, 1))) continue; // the package itself (minus transit exclusions)
      if (!existsSync(abs)) continue; // nothing there to hash (an output path, a name the test creates)
      outside.push({ abs, rel: relative(root, abs).split(sep).join('/'), from: relative(root, r.from) });
    }
    const ignored = gitIgnored(root, outside.map((o) => o.rel));
    const seenRel = new Set();
    // Code or a package.json loaded from a workspace package that is not a dependency brings that package's external
    // dependencies along; turbo hashes only this package's own, so the lockfile must be an input too.
    const foreign = outside.find((o) => !ignored.has(o.rel) && !inAllowed(o.abs, allowedDirs)
      && [...pkgs.values()].some((q) => within(o.abs, q.dir)) && (CODE_EXT.test(o.rel) || o.rel.endsWith('/package.json')));
    if (foreign) outside.push({ abs: join(root, 'pnpm-lock.yaml'), rel: 'pnpm-lock.yaml', from: `${foreign.from} (loads ${foreign.rel})` });
    for (const o of outside) {
      if (ignored.has(o.rel)) continue;
      if (KNOWN_UNREAD.some((k) => k.pkg === p.name && k.path === o.rel)) continue;
      if (!listing.has(`${p.name} ${task}`)) listing.set(`${p.name} ${task}`, new Set());
      listing.get(`${p.name} ${task}`).add(o.rel);
      if (inAllowed(o.abs, allowedDirs)) continue;
      if (globals.includes(o.rel)) continue;
      if (globCovers(globs, o.rel)) continue;
      if (seenRel.has(o.rel)) continue;
      seenRel.add(o.rel);
      const isDir = statSync(o.abs).isDirectory();
      violations.push({ pkg: p.name, task, rel: o.rel, from: o.from, suggest: suggestGlob(o.rel, isDir) });
    }
  };

  for (const p of pkgs.values()) {
    const deps = [...transitiveDeps(pkgs, p.name)].map((d) => pkgs.get(d));
    // A dependency covers its files except those its transit inputs exclude ("!test/**"): those are not in its hash.
    const depDirs = deps.map((d) => ({ dir: d.dir, exclude: excludedInputs(d.dir, 'transit') }));
    const own = { dir: p.dir, exclude: [] };
    const ownForDependents = { dir: p.dir, exclude: excludedInputs(p.dir, 'transit') };
    const depTransit = deps.flatMap((d) => declaredInputs(root, d.dir, 'transit'));
    const ownTransit = declaredInputs(root, p.dir, 'transit');
    // What dependents load (exports): must be covered without the package's test-only inputs.
    const provided = new Set([p.name, ...deps.map((d) => d.name)]);
    const followBare = (b) => (pkgs.has(b) && !provided.has(b) ? exportRoots(pkgs.get(b)) : []);
    evaluateRefs(p, 'transit', closure(exportRoots(p), p.dir, followBare), [ownForDependents, ...depDirs], [...ownTransit, ...depTransit]);
    // What the package's own tests load.
    const testGlobs = [...declaredInputs(root, p.dir, 'test'), ...depTransit];
    evaluateRefs(p, 'test', closure(testRoots(p.dir), p.dir, followBare), [own, ...depDirs], testGlobs);
  }
  return { violations, listing };
}

// ---------------------------------------------------------------------------------------------------------------------
// CLI

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const ri = argv.indexOf('--root');
  const root = ri >= 0 ? argv[ri + 1] : resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const { violations, listing } = check(root);
  if (argv.includes('--list')) {
    for (const [k, v] of [...listing].sort()) console.log(`${k}:\n  ${[...v].sort().join('\n  ')}`);
  }
  if (violations.length === 0) {
    console.log('check-test-inputs: every out-of-package path a test reads is a workspace dependency or a declared input');
    process.exit(0);
  }
  console.error(`check-test-inputs: ${violations.length} uncovered read(s). A change to these paths would not re-run the tests that read them.`);
  for (const v of violations) {
    console.error(`  ${v.pkg} (${v.task}): ${v.rel}  read by ${v.from}; add "$TURBO_ROOT$/${v.suggest}" to its turbo.json tasks.${v.task}.inputs`);
  }
  process.exit(1);
}
