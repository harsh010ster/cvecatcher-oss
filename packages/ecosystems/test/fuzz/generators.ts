/**
 * Structured worst cases a byte-level mutator rarely reaches: valid files with 10^5 entries whose cross references
 * (dependency lists, `require` maps, repeated `deps:` keys) make a naive reader quadratic, deep nesting in each
 * format's own syntax, and huge single values. Used for the scale properties of every reader; the owned formats
 * (Cargo, Composer, Bundler, Mix) get format-aware shapes.
 */
export const N = 100_000;

const range = (n: number) => Array.from({ length: n }, (_, i) => i);

export interface ScaleCase {
  name: string;
  path: string;
  content: string;
  siblings?: Record<string, string>;
}

/** Cargo.lock: an app depending on N crates, each depending on the one before it and on "core" (two versions of it). */
function cargoLock(n: number): string {
  const src = 'source = "registry+https://github.com/rust-lang/crates.io-index"';
  const pk = range(n).map((i) => `[[package]]\nname = "c${i}"\nversion = "1.0.${i}"\n${src}\ndependencies = [\n "core 1.0.0",\n${i ? ` "c${i - 1}",\n` : ''}]\n`);
  return `version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n${range(n).map((i) => ` "c${i}",`).join('\n')}\n "core 1.0.0",\n]\n\n[[package]]\nname = "core"\nversion = "1.0.0"\n${src}\n\n[[package]]\nname = "core"\nversion = "2.0.0"\n${src}\n\n${pk.join('\n')}`;
}

/** composer.lock: N packages that all require the same package (the dependents' ranges accumulate per name). */
function composerLock(n: number): string {
  const pk = range(n).map((i) => `{"name":"v${i}/p${i}","version":"1.0.${i}","require":{"shared/lib":"^1.${i % 50}","v${(i + 1) % n}/p${(i + 1) % n}":"*"}}`);
  return `{"packages":[{"name":"shared/lib","version":"1.2.3"},${pk.join(',')}],"packages-dev":[]}`;
}

/** Gemfile.lock: N specs with dependencies, N DEPENDENCIES lines, N platforms of one gem. */
function gemfileLock(n: number): string {
  const specs = range(n).map((i) => `    g${i} (1.0.${i})\n      g${(i + 1) % n} (>= 0)\n      shared (~> 1.0)`);
  const plats = range(Math.min(n, 5000)).map((i) => `    shared (1.0.0-p${i})`);
  return `GEM\n  remote: https://rubygems.org/\n  specs:\n    shared (1.0.0)\n${plats.join('\n')}\n${specs.join('\n')}\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n${range(n).map((i) => `  g${i} (~> 1.0)`).join('\n')}\n\nBUNDLED WITH\n   2.4.10\n`;
}

/** Gemfile: N gem lines and N nested group blocks. */
function gemfile(n: number): string {
  return `source "https://rubygems.org"\n${range(n).map((i) => `group :g${i} do`).join('\n')}\n${range(n).map((i) => `gem "g${i}", "~> 1.${i}", require: false`).join('\n')}\n${range(n).map(() => 'end').join('\n')}\n`;
}

/** mix.lock: N hex packages each with a dependency list. */
function mixLock(n: number): string {
  const e = range(n).map((i) => `  "p${i}": {:hex, :p${i}, "1.0.${i}", "abc", [:mix], [{:p${(i + 1) % n}, "~> 1.0", [hex: :p${(i + 1) % n}, repo: "hexpm", optional: false]}, {:shared, "~> 1.0", [hex: :shared, repo: "hexpm", optional: false]}], "hexpm", "def"},`);
  return `%{\n  "shared": {:hex, :shared, "1.2.3", "abc", [:mix], [], "hexpm", "def"},\n${e.join('\n')}\n}\n`;
}

/** mix.exs: many `deps:` keys (every one starts a parse of the list after it). */
function mixExs(n: number): string {
  return `defmodule App.MixProject do\n  use Mix.Project\n  def project do\n    [app: :app, ${range(n).map((i) => `deps: [{:d${i}, "~> 1.0"}]`).join(', ')}]\n  end\nend\n`;
}

export function ownedScaleCases(n = N): ScaleCase[] {
  return [
    { name: 'Cargo.lock with 10^5 crates and shared dependencies', path: 'Cargo.lock', content: cargoLock(n) },
    { name: 'Cargo.toml with 10^5 dependencies', path: 'Cargo.toml', content: `[package]\nname = "app"\n\n[dependencies]\n${range(n).map((i) => `c${i} = "1.${i}"`).join('\n')}\n`, siblings: { 'Cargo.lock': cargoLock(Math.min(n, 2000)) } },
    { name: 'composer.lock with 10^5 packages requiring one package', path: 'composer.lock', content: composerLock(n), siblings: { 'composer.json': `{"require":{${range(Math.min(n, 1000)).map((i) => `"v${i}/p${i}":"^1.0"`).join(',')}}}` } },
    { name: 'composer.json with 10^5 requirements', path: 'composer.json', content: `{"require":{${range(n).map((i) => `"v${i}/p${i}":"^1.${i}"`).join(',')}}}` },
    { name: 'Gemfile.lock with 10^5 specs', path: 'Gemfile.lock', content: gemfileLock(n) },
    { name: 'Gemfile with 10^5 gems and groups', path: 'Gemfile', content: gemfile(n) },
    { name: 'mix.lock with 10^5 packages', path: 'mix.lock', content: mixLock(n), siblings: { 'mix.exs': mixExs(100) } },
    { name: 'mix.exs with 10^4 deps: keys', path: 'mix.exs', content: mixExs(Math.min(n, 10_000)) },
    { name: 'mix.lock beside a mix.exs with 10^4 deps: keys', path: 'mix.lock', content: mixLock(100), siblings: { 'mix.exs': mixExs(Math.min(n, 10_000)) } },
  ];
}

/** Deep nesting and huge values in each owned format's own syntax. */
export function ownedNestingCases(depth = N): ScaleCase[] {
  const huge = 'x'.repeat(4_000_000);
  return [
    { name: 'Cargo.lock with deeply nested inline arrays', path: 'Cargo.lock', content: `[[package]]\nname = "a"\nversion = "1"\ndependencies = ${'['.repeat(depth)}${']'.repeat(depth)}\n` },
    { name: 'Cargo.toml with deeply nested inline tables', path: 'Cargo.toml', content: `[dependencies]\nserde = ${'{ a = '.repeat(depth)}1${' }'.repeat(depth)}\n` },
    { name: 'Cargo.toml with a deep dotted key', path: 'Cargo.toml', content: `[dependencies]\n${range(depth).map((i) => `k${i}`).join('.')} = "1"\n` },
    { name: 'composer.lock with deeply nested JSON', path: 'composer.lock', content: `{"packages":[${'['.repeat(depth)}${']'.repeat(depth)}]}` },
    { name: 'composer.json with a 4 MB constraint', path: 'composer.json', content: `{"require":{"a/b":"${huge}"}}` },
    { name: 'Gemfile.lock with a 4 MB spec line', path: 'Gemfile.lock', content: `GEM\n  remote: x\n  specs:\n    ${huge} (1.0.0${'-'.repeat(1000)}\n` },
    { name: 'Gemfile.lock with a 4 MB unbalanced spec line', path: 'Gemfile.lock', content: `GEM\n  remote: x\n  specs:\n    a (${' ('.repeat(200_000)}\n` },
    { name: 'Gemfile with a 4 MB gem line', path: 'Gemfile', content: `gem "a"${', "1"'.repeat(200_000)}, group: ${':g, '.repeat(200_000)}\ngroup ${' '.repeat(200_000)}x\n` },
    { name: 'Gemfile with a long group line that never says do', path: 'Gemfile', content: `group ${':a, '.repeat(100_000)}  \n` },
    { name: 'mix.lock with deeply nested lists', path: 'mix.lock', content: `%{"a": ${'['.repeat(depth)}${']'.repeat(depth)}}` },
    { name: 'mix.lock with deeply nested maps', path: 'mix.lock', content: `${'%{"a" => '.repeat(depth)}1${'}'.repeat(depth)}` },
    { name: 'mix.exs with deeply nested deps', path: 'mix.exs', content: `defp deps do\n  [${'{'.repeat(depth)}${'}'.repeat(depth)}]\nend\n` },
    { name: 'mix.exs with an unterminated interpolation in a 4 MB string', path: 'mix.exs', content: `defp deps do\n  [{:a, "${'#{'.repeat(1_000_000)}"}]\nend\n` },
    { name: 'mix.lock with 10^5 unterminated strings', path: 'mix.lock', content: `%{${'"\\'.repeat(N)}` },
  ];
}

/** Format-agnostic scale inputs for every reader: what a hostile file looks like to a reader we do not know. */
export function genericScaleInputs(): { name: string; content: string }[] {
  return [
    { name: '10^5 nested [', content: '['.repeat(N) },
    { name: '10^5 nested {', content: '{'.repeat(N) },
    { name: '10^5 nested JSON arrays, balanced', content: `${'['.repeat(N)}${']'.repeat(N)}` },
    { name: '10^5 nested JSON objects', content: `${'{"a":'.repeat(N)}1${'}'.repeat(N)}` },
    { name: '10^5 indentation levels', content: range(5_000).map((i) => `${' '.repeat(i)}k${i}:`).join('\n') },
    { name: '4 MB single line', content: 'a'.repeat(4_000_000) },
    { name: '10^5 empty lines', content: '\n'.repeat(N) },
    { name: '10^5 NUL bytes', content: '\u0000'.repeat(N) },
    { name: '10^5 XML elements', content: `<Project>${'<ItemGroup>'.repeat(N)}` },
    { name: '10^5 open quotes', content: '"'.repeat(N + 1) },
  ];
}
