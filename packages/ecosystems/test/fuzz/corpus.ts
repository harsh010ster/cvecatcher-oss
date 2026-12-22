/**
 * Seeds: the real manifests and lockfiles of the ecosystems test fixtures and of the golden corpus
 * (apps/cli/test/golden/<case>/repo). A file is a seed for a target when the unmutated file parses to at least one
 * declaration, so new fixtures join the fuzz corpus without editing this list.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { FuzzTarget } from './harness.js';

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../../..');

export interface SeedFile {
  /** Where it came from, for reports ("packages/ecosystems/test/hex/fixtures/mix.lock"). */
  origin: string;
  /** Repo-relative path the reader is given (fixture prefixes such as "immich." removed). */
  path: string;
  content: string;
  /** Other files of the same fixture directory / golden repo, by repo-relative path (what ManifestFiles serves). */
  siblings: ReadonlyMap<string, string>;
}

export interface Seed extends SeedFile {
  target: FuzzTarget;
}

/** Fixture names that carry a variant prefix or suffix ("package-lock.v3.json", "immich.pubspec.lock"). */
const ALIASES: Readonly<Record<string, string>> = {
  'package-lock.v1.json': 'package-lock.json',
  'package-lock.v3.json': 'package-lock.json',
  'pyproject.poetry.toml': 'pyproject.toml',
  'pyproject.pep621.toml': 'pyproject.toml',
  'synthetic-tests.packages.lock.json': 'packages.lock.json',
};

/** Registry responses and other recorded HTTP bodies are not repository files. */
const NOT_A_MANIFEST = /(^|\/)(index-[^/]*\.jsonl|crandb-[^/]*|api-[^/]*|preferred-[^/]*|registration-[^/]*|p2_[^/]*|refs-[^/]*|changelog-[^/]*|[^/]*\.(releases|versions|packument|gem|nuspec|list|maven-metadata)\.[^/]*|[^/]*\.package\.json|node-tags[^/]*|requests\.json|github\.com_[^/]*|golang\.org_[^/]*|expected\.json|cdxgen\.json|SOURCE|[^/]*\.zip)$/;

function walk(dir: string): string[] {
  const out: string[] = [];
  let names: string[];
  try { names = readdirSync(dir).sort(); } catch { return out; }
  for (const n of names) {
    const p = join(dir, n);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...walk(p));
    else if (st.isFile()) out.push(p);
  }
  return out;
}

const posixRel = (from: string, to: string) => relative(from, to).split(sep).join('/');

/** Candidate names for a fixture file: as written, its alias, then every "prefix." stripped ("a.b.pubspec.lock" -> ...). */
function candidateNames(base: string): string[] {
  const out = [ALIASES[base] ?? base];
  for (let i = base.indexOf('.'); i > 0; i = base.indexOf('.', i + 1)) out.push(base.slice(i + 1));
  return [...new Set(out)].filter(Boolean);
}

/** Every fixture directory and golden repo, as groups of files sharing one ManifestFiles view. */
function groups(): { root: string; files: string[] }[] {
  const out: { root: string; files: string[] }[] = [];
  const ecoTest = join(REPO_ROOT, 'packages/ecosystems/test');
  for (const f of walk(ecoTest).filter((p) => p.includes(`${sep}fixtures${sep}`) && !p.includes(`${sep}fuzz${sep}`))) {
    const root = f.slice(0, f.indexOf(`${sep}fixtures${sep}`) + `${sep}fixtures`.length);
    let g = out.find((x) => x.root === root);
    if (!g) out.push((g = { root, files: [] }));
    g.files.push(f);
  }
  const golden = join(REPO_ROOT, 'apps/cli/test/golden');
  for (const c of (() => { try { return readdirSync(golden).sort(); } catch { return []; } })()) {
    const root = join(golden, c, 'repo');
    const files = walk(root);
    if (files.length) out.push({ root, files });
  }
  return out;
}

/** Fixture files with their sibling views (no target assignment yet). */
export function seedFiles(): SeedFile[] {
  const out: SeedFile[] = [];
  for (const g of groups()) {
    const entries = g.files
      .map((f) => ({ abs: f, rel: posixRel(g.root, f) }))
      .filter((e) => !NOT_A_MANIFEST.test(e.rel) && statSync(e.abs).size <= 2 * 1024 * 1024);
    const siblings = new Map<string, string>();
    const texts = new Map<string, string>();
    for (const e of entries) {
      const text = readFileSync(e.abs, 'latin1').includes('\u0000') ? readFileSync(e.abs, 'latin1') : readFileSync(e.abs, 'utf8');
      texts.set(e.rel, text);
      const d = e.rel.includes('/') ? e.rel.slice(0, e.rel.lastIndexOf('/') + 1) : '';
      const canon = `${d}${candidateNames(e.rel.slice(d.length))[0]}`;
      if (!siblings.has(canon)) siblings.set(canon, text);
    }
    for (const e of entries) {
      const d = e.rel.includes('/') ? e.rel.slice(0, e.rel.lastIndexOf('/') + 1) : '';
      for (const name of candidateNames(e.rel.slice(d.length))) {
        out.push({ origin: posixRel(REPO_ROOT, e.abs), path: `${d}${name}`, content: texts.get(e.rel)!, siblings });
      }
    }
  }
  return out;
}

/** Small hand-written seeds for formats the fixtures do not hold (so every reader has at least one). */
export const INLINE_SEEDS: readonly { path: string; content: string }[] = [
  // NuGet project whose version cannot be resolved without restore: the only kind that yields NuGet coverage gaps.
  { path: 'src/App/App.csproj', content: '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n    <PackageReference Include="Newtonsoft.Json" Version="$(JsonVersion)" />\n    <PackageReference Include="Serilog" Version="3.1.1" />\n  </ItemGroup>\n</Project>\n' },
  { path: 'pnpm-lock.yaml', content: "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.0\n        version: 4.17.21\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\nsnapshots:\n  lodash@4.17.21: {}\n" },
  { path: 'bun.lock', content: '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "app", "dependencies": { "hono": "^4.0.0" } } },\n  "packages": { "hono": ["hono@4.6.0", "", {}, "sha512-x"] }\n}\n' },
  { path: 'deno.lock', content: '{\n  "version": "4",\n  "specifiers": { "npm:hono@^4": "4.6.0" },\n  "npm": { "hono@4.6.0": { "integrity": "sha512-x" } },\n  "workspace": { "dependencies": ["npm:hono@^4"] }\n}\n' },
  { path: 'Pipfile.lock', content: '{"_meta": {"hash": {"sha256": "x"}}, "default": {"requests": {"version": "==2.31.0"}}, "develop": {"pytest": {"version": "==8.0.0"}}}\n' },
  { path: 'uv.lock', content: 'version = 1\n\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\ndependencies = [{ name = "requests" }]\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\nsource = { registry = "https://pypi.org/simple" }\n' },
  { path: 'pdm.lock', content: '[metadata]\ngroups = ["default"]\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\ngroups = ["default"]\n' },
  { path: 'requirements-dev.txt', content: '-r requirements.txt\nrequests==2.31.0 \\\n    --hash=sha256:abc\nflask>=2.0  # via app\n-c constraints.txt\n' },
  { path: 'packages.config', content: '<?xml version="1.0" encoding="utf-8"?>\n<packages>\n  <package id="Newtonsoft.Json" version="13.0.1" targetFramework="net48" />\n</packages>\n' },
  { path: 'App.csproj', content: '<Project Sdk="Microsoft.NET.Sdk">\n  <ItemGroup>\n    <PackageReference Include="Moq" Version="4.20.70" />\n    <PackageReference Include="Serilog">\n      <Version>3.1.1</Version>\n    </PackageReference>\n  </ItemGroup>\n</Project>\n' },
  { path: 'Directory.Packages.props', content: '<Project>\n  <ItemGroup>\n    <PackageVersion Include="Moq" Version="4.20.70" />\n  </ItemGroup>\n</Project>\n' },
  { path: 'gradle/libs.versions.toml', content: '[versions]\nktor = "2.3.0"\n\n[libraries]\nktor-core = { module = "io.ktor:ktor-server-core", version.ref = "ktor" }\nguava = "com.google.guava:guava:32.0.0-jre"\n' },
  { path: 'deps.edn', content: '{:deps {org.clojure/clojure {:mvn/version "1.11.1"}\n        ring/ring-core {:mvn/version "1.10.0"}}\n :aliases {:test {:extra-deps {lambdaisland/kaocha {:mvn/version "1.87.1366"}}}}}\n' },
  { path: 'project.clj', content: '(defproject app "0.1.0"\n  :dependencies [[org.clojure/clojure "1.11.1"]\n                 [ring/ring-core "1.10.0"]])\n' },
  { path: 'build.sbt', content: 'scalaVersion := "2.13.12"\nlibraryDependencies ++= Seq(\n  "org.typelevel" %% "cats-core" % "2.10.0",\n  "org.scalatest" %% "scalatest" % "3.2.17" % Test\n)\n' },
  { path: 'Gemfile.lock', content: 'GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n    rails (7.1.0)\n      rack (>= 2.2.4)\n\nGIT\n  remote: https://github.com/x/y.git\n  revision: abc\n  specs:\n    y (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (~> 7.1)\n  y!\n\nBUNDLED WITH\n   2.4.10\n' },
  { path: 'composer.lock', content: '{"packages": [{"name": "guzzlehttp/guzzle", "version": "7.8.1", "require": {"guzzlehttp/psr7": "^2.0", "php": "^7.2"}}, {"name": "guzzlehttp/psr7", "version": "2.6.2"}], "packages-dev": [{"name": "phpunit/phpunit", "version": "10.5.0"}]}\n' },
  { path: 'mix.lock', content: '%{\n  "plug": {:hex, :plug, "1.15.3", "abc", [:mix], [{:mime, "~> 1.0 or ~> 2.0", [hex: :mime, repo: "hexpm", optional: false]}], "hexpm", "def"},\n  "mime": {:hex, :mime, "2.0.5", "abc", [:mix], [], "hexpm", "def"},\n  "dep": {:git, "https://github.com/x/dep.git", "abc", [branch: "main"]},\n}\n' },
  { path: 'Cargo.lock', content: 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "serde",\n "x 1.0.0 (git+https://github.com/x/x)",\n]\n\n[[package]]\nname = "serde"\nversion = "1.0.190"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[[package]]\nname = "x"\nversion = "1.0.0"\nsource = "git+https://github.com/x/x#abc"\n' },
];

/**
 * Seeds per target in CI: the golden corpus grew from 6 to 28 repos (some with ~10^4-entry lockfiles), and every seed
 * is mutated many times, so an uncapped corpus turned an 11 s suite into minutes. The smallest parseable files are
 * taken first (deterministic); FUZZ_MAX_SEEDS / FUZZ_MAX_SEED_BYTES raise the caps for long local runs.
 */
const MAX_SEEDS_PER_TARGET = Number(process.env['FUZZ_MAX_SEEDS'] ?? 6);
const MAX_SEED_BYTES = Number(process.env['FUZZ_MAX_SEED_BYTES'] ?? 64 * 1024);

/** Assigns each seed file to the targets that parse it unmutated into a non-empty result (capped per target). */
export function seedsFor(targets: readonly FuzzTarget[], files: readonly SeedFile[] = seedFiles()): Seed[] {
  const bySize = (a: SeedFile, b: SeedFile) => a.content.length - b.content.length || (a.origin < b.origin ? -1 : a.origin > b.origin ? 1 : 0);
  // Small files first; files above the byte cap come last and are only used by a target that found no smaller seed.
  const all: SeedFile[] = [
    ...INLINE_SEEDS.map((s) => ({ origin: `inline:${s.path}`, path: s.path, content: s.content, siblings: new Map([[s.path, s.content]]) })),
    ...files.filter((f) => f.content.length <= MAX_SEED_BYTES).sort(bySize),
    ...files.filter((f) => f.content.length > MAX_SEED_BYTES).sort(bySize),
  ];
  const out: Seed[] = [];
  for (const t of targets) {
    const taken = new Set<string>();
    for (const f of all) {
      if (taken.size >= MAX_SEEDS_PER_TARGET || (taken.size > 0 && f.content.length > MAX_SEED_BYTES)) break;
      if (taken.has(f.origin)) continue;
      let ok = false;
      try {
        const r = t.run(f.path, f.content, { read: (p) => f.siblings.get(p), listDirs: () => [] });
        ok = Array.isArray(r) && r.length > 0;
      } catch {
        ok = false;
      }
      if (ok) {
        taken.add(f.origin);
        out.push({ ...f, target: t });
      }
    }
  }
  return out;
}
