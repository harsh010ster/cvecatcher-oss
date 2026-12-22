import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { ManifestParseError } from '../../src/npm/index.js';
import {
  mixLockCoverageGaps, parseHexManifest, parseMixExs, parseMixLock, parseMixProject, parseTerm, TermSyntaxError,
} from '../../src/hex/index.js';

const fx = (f: string) => readFileSync(fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url)), 'utf8');
const LOCK = fx('mix.lock');
const EXS = fx('mix.exs');

describe('Elixir term reader', () => {
  it('reads literals without evaluating anything', () => {
    expect(parseTerm('%{"a": {:hex, :b, "1.0.0", [x: true]}, "c" => [1, -2.5]}')).toEqual({
      t: 'map',
      entries: [
        [{ t: 'str', v: 'a' }, { t: 'tuple', items: [{ t: 'atom', v: 'hex' }, { t: 'atom', v: 'b' }, { t: 'str', v: '1.0.0' }, { t: 'list', items: [{ t: 'kw', key: 'x', value: { t: 'atom', v: 'true' } }] }] }],
        [{ t: 'str', v: 'c' }, { t: 'list', items: [{ t: 'num', v: '1' }, { t: 'num', v: '-2.5' }] }],
      ],
    });
  });
  it('keeps code as opaque source text', () => {
    expect(parseTerm('[runtime: Mix.env() in [:dev, :prod], x: System.get_env("X")]')).toEqual({
      t: 'list',
      items: [
        { t: 'kw', key: 'runtime', value: { t: 'expr', src: 'Mix.env() in [:dev, :prod]' } },
        { t: 'kw', key: 'x', value: { t: 'expr', src: 'System.get_env("X")' } },
      ],
    });
  });
  it('handles escapes, quoted atoms and comments', () => {
    expect(parseTerm('[:"odd atom", "a\\"b", # comment\n :ok]')).toEqual({
      t: 'list', items: [{ t: 'atom', v: 'odd atom' }, { t: 'str', v: 'a"b' }, { t: 'atom', v: 'ok' }],
    });
  });
  it('rejects malformed input', () => {
    expect(() => parseTerm('%{"a": {:hex')).toThrow(TermSyntaxError);
    expect(() => parseTerm('[1] [2]')).toThrow(TermSyntaxError);
  });
});

describe('parseMixLock', () => {
  const entries = parseMixLock('mix.lock', LOCK);
  it('reads hex, git and other entries, sorted by app', () => {
    expect(entries.map((e) => `${e.kind}:${e.app}`)).toEqual([
      'git:bamboo_postmark', 'hex:chatterbox', 'hex:cloak', 'hex:cowlib', 'hex:credo', 'hex:ex_aws', 'hex:hpack', 'hex:internal_auth',
      'hex:jason', 'hex:mime', 'hex:old_style', 'hex:phoenix', 'hex:plug', 'other:shared_lib',
    ]);
  });
  it('maps the lock key (app) to the Hex package name', () => {
    expect(entries.find((e) => e.app === 'hpack')).toMatchObject({ kind: 'hex', name: 'hpack_erl', version: '0.3.0', repo: 'hexpm' });
    expect(entries.find((e) => e.app === 'chatterbox')).toMatchObject({
      name: 'ts_chatterbox', deps: [{ app: 'hpack', name: 'hpack_erl', requirement: '~> 0.3.0', optional: false }],
    });
  });
  it('keeps git commits and private repos', () => {
    expect(entries.find((e) => e.app === 'bamboo_postmark')).toEqual({
      kind: 'git', app: 'bamboo_postmark', url: 'https://github.com/example/bamboo_postmark.git', ref: 'c6a773d1b7a4e5c9ec802ace64b5bb526504c25a',
    });
    expect(entries.find((e) => e.app === 'internal_auth')).toMatchObject({ repo: 'hexpm:acme' });
  });
  it('accepts old locks without the repo field (public)', () => {
    expect(entries.find((e) => e.app === 'old_style')).toMatchObject({ kind: 'hex', version: '1.0.0', repo: 'hexpm', deps: [] });
  });
  it('rejects files that are not a lock map', () => {
    expect(() => parseMixLock('mix.lock', '[1, 2]')).toThrow(ManifestParseError);
    expect(() => parseMixLock('mix.lock', '%{"a": {:hex')).toThrow(ManifestParseError);
  });
});

describe('parseMixExs', () => {
  const deps = parseMixExs('mix.exs', EXS);
  const by = (app: string) => deps.find((d) => d.app === app);
  it('reads the literal deps list only (not the heredoc, not `++ extra_deps()`)', () => {
    expect(deps.map((d) => d.app)).toEqual([
      'bamboo_postmark', 'cloak', 'credo', 'ex_aws', 'hpack', 'internal_auth', 'phoenix', 'plug', 'release_only', 'shared_lib',
    ]);
  });
  it('reads requirements, renames, overrides and sources', () => {
    expect(by('phoenix')).toMatchObject({ name: 'phoenix', requirement: '~> 1.8.2', source: 'hex', devOnly: false, override: false });
    expect(by('plug')).toMatchObject({ override: true });
    expect(by('hpack')).toMatchObject({ name: 'hpack_erl', requirement: '~> 0.3.0' });
    expect(by('bamboo_postmark')).toMatchObject({ source: 'git', requirement: '' });
    expect(by('shared_lib')).toMatchObject({ source: 'path' });
    expect(by('internal_auth')).toMatchObject({ privateRepo: 'hexpm:acme' });
  });
  it('marks only: dev/test deps as development and anything shipping as runtime', () => {
    expect(by('credo')).toMatchObject({ only: ['dev', 'test'], devOnly: true });
    expect(by('release_only')).toMatchObject({ only: ['prod', 'ce'], devOnly: false });
    // runtime: <expression> is opaque and never evaluated
    expect(by('ex_aws')).toMatchObject({ devOnly: false });
  });
  it('accepts `defp deps, do: [...]` and an inline `deps: [...]`', () => {
    expect(parseMixExs('mix.exs', 'defp deps, do: [{:jason, "~> 1.4", only: :test}]')).toEqual([
      { app: 'jason', name: 'jason', requirement: '~> 1.4', source: 'hex', only: ['test'], devOnly: true, override: false, optional: false },
    ]);
    expect(parseMixExs('mix.exs', 'def project, do: [app: :x, deps: [{:plug, ">= 0.0.0"}, {:sibling, in_umbrella: true}]]').map((d) => `${d.app}:${d.source}`))
      .toEqual(['plug:hex', 'sibling:umbrella']);
  });
  it('returns [] when there is no literal deps list', () => {
    expect(parseMixExs('mix.exs', 'defmodule X do\n  def deps, do: Application.get_env(:x, :deps)\nend')).toEqual([]);
  });
});

describe('parseMixProject / parseHexManifest', () => {
  const decls = parseHexManifest('mix.exs', EXS, { path: 'mix.lock', content: LOCK });
  const by = (n: string) => decls.filter((d) => d.name === n);
  it('resolves every public Hex package from the lock and attributes it to mix.lock', () => {
    expect(decls.filter((d) => d.resolved).map((d) => `${d.name}@${d.resolved}`)).toEqual([
      'cloak@1.1.4', 'cowlib@2.21.0', 'credo@1.7.19', 'ex_aws@2.5.1', 'hpack_erl@0.3.0', 'jason@1.4.4', 'mime@2.0.7',
      'old_style@1.0.0', 'phoenix@1.8.9', 'plug@1.20.3', 'ts_chatterbox@0.16.0',
    ]);
    expect(new Set(decls.map((d) => d.manifestPath))).toEqual(new Set(['mix.lock']));
  });
  it('marks direct deps and scope from mix.exs', () => {
    expect(by('phoenix')).toEqual([{ name: 'phoenix', constraint: '~> 1.8.2', resolved: '1.8.9', direct: true, manifestPath: 'mix.lock', scope: 'runtime' }]);
    expect(by('credo')[0]).toMatchObject({ direct: true, scope: 'development' });
    expect(by('hpack_erl')[0]).toMatchObject({ direct: true, constraint: '~> 0.3.0' });
  });
  it('gives transitive deps the requirement their dependents place on them, else an exact pin', () => {
    expect(by('jason')[0]).toEqual({ name: 'jason', constraint: '~> 1.0', resolved: '1.4.4', direct: false, manifestPath: 'mix.lock' }); // 3 dependents, 1 requirement
    expect(by('mime')[0]).toMatchObject({ constraint: '== 2.0.7' }); // two different requirements
    expect(by('cowlib')[0]).toMatchObject({ constraint: '== 2.21.0' }); // no dependent in the lock
  });
  it('never gives git, path or private-repo packages a version (listed, not matched)', () => {
    expect(by('bamboo_postmark')).toEqual([{
      name: 'bamboo_postmark', constraint: 'git https://github.com/example/bamboo_postmark.git#c6a773d1b7a4e5c9ec802ace64b5bb526504c25a',
      direct: true, manifestPath: 'mix.lock', scope: 'runtime',
    }]);
    expect(by('shared_lib')[0]?.resolved).toBeUndefined();
    expect(by('internal_auth')).toEqual([{ name: 'internal_auth', constraint: '~> 0.4 (hexpm:acme)', direct: true, manifestPath: 'mix.lock', scope: 'runtime' }]);
  });
  it('a lock alone yields every package as transitive', () => {
    const lockOnly = parseHexManifest('apps/api/mix.lock', LOCK);
    expect(lockOnly.every((d) => !d.direct && d.manifestPath === 'apps/api/mix.lock')).toBe(true);
    expect(lockOnly.filter((d) => d.resolved)).toHaveLength(11);
  });
  it('a mix.exs alone yields direct requirements without versions', () => {
    const exsOnly = parseHexManifest('mix.exs', EXS);
    expect(exsOnly.every((d) => d.direct && d.resolved === undefined)).toBe(true);
    expect(exsOnly.map((d) => d.name)).toEqual(['bamboo_postmark', 'cloak', 'credo', 'ex_aws', 'hpack_erl', 'internal_auth', 'phoenix', 'plug', 'release_only']);
  });
  it('umbrella: a dep is runtime if any app needs it at runtime', () => {
    const d = parseMixProject({ path: 'mix.lock', content: LOCK }, [
      { path: 'apps/web/mix.exs', content: 'defp deps do [{:plug, "~> 1.13", only: :test}] end' },
      { path: 'apps/api/mix.exs', content: 'defp deps do [{:plug, "~> 1.14"}] end' },
    ]);
    expect(d.find((x) => x.name === 'plug')).toMatchObject({ direct: true, scope: 'runtime', constraint: '~> 1.13' });
  });
  it('is deterministic', () => {
    expect(JSON.stringify(parseHexManifest('mix.exs', EXS, { path: 'mix.lock', content: LOCK }))).toBe(JSON.stringify(decls));
  });
  it('rejects other files', () => expect(() => parseHexManifest('rebar.config', '')).toThrow(ManifestParseError));
});

describe('mixLockCoverageGaps', () => {
  it('lists git, unsupported-source and private packages', () => {
    expect(mixLockCoverageGaps('mix.lock', LOCK)).toEqual([
      'mix.lock: 1 Hex git dependencies have no version and were not checked (bamboo_postmark)',
      'mix.lock: 1 Hex dependencies from an unsupported source were not checked (shared_lib)',
      'mix.lock: 1 private Hex packages are not covered by public advisories (internal_auth)',
    ]);
  });
  it('is empty for a fully public lock', () => expect(mixLockCoverageGaps('mix.lock', '%{"a": {:hex, :a, "1.0.0", "x", [:mix], [], "hexpm", "y"}}')).toEqual([]));
});
