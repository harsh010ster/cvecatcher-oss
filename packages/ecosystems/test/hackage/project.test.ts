/**
 * `.cabal` files read in their project context (stack.yaml, cabal.project, freeze, stack.yaml.lock), as the
 * golden case jgm/pandoc needs: no lockfile is committed, so stack.yaml's versioned extra-deps are the only pins.
 * Fixtures `pandoc.stack.yaml` / `pandoc.cabal.project` are pandoc's files at 7dcbc37.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  gitPinPackageNames, HackageAdapter, HackageManifestError, readCabalProject, readStackYaml, resolveCabalProject,
  type HackageDeclaration, type HaskellProjectFiles,
} from '../../src/hackage/index.js';
import { HackageVersionScheme } from '../../../matching/src/schemes/hackage.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const adapter = (localPackages?: string[]) => new HackageAdapter({ http: new RecordedHttpClient({}), scheme: new HackageVersionScheme(), ...(localPackages ? { localPackages } : {}) });

/** In-memory repository: path -> content; listDirs from the paths. Reads of paths with `..` are refused, like repoFiles. */
function repo(files: Record<string, string>): HaskellProjectFiles & { reads: string[] } {
  const reads: string[] = [];
  return {
    reads,
    read(p) { reads.push(p); return p.split('/').includes('..') ? undefined : files[p]; },
    listDirs(dir) {
      const pre = dir ? `${dir}/` : '';
      return [...new Set(Object.keys(files).filter((f) => f.startsWith(pre) && f.slice(pre.length).includes('/')).map((f) => f.slice(pre.length).split('/')[0]!))].sort();
    },
  };
}

const CLI = 'name: pandoc-cli\nversion: 3.8\nexecutable pandoc\n  build-depends: base >= 4.12 && < 5, pandoc >= 3.8, pandoc-server >= 0.1, skylighting, texmath, commonmark >= 0.2, text\n';
const PANDOC = 'name: pandoc\nversion: 3.8\nlibrary\n  build-depends: base, skylighting >= 0.15 && < 0.16, JuicyPixels >= 3.1.6.1 && < 3.4, texmath >= 0.12.10 && < 0.13\n';
const SERVER = 'name: pandoc-server\nversion: 0.1.1\nlibrary\n  build-depends: base, pandoc, doctemplates >= 0.11 && < 0.12\n';
const LUA = 'name: pandoc-lua-engine\nversion: 0.5\nlibrary\n  build-depends: base, pandoc, hslua >= 2.3 && < 2.6\n';
const PANDOC_REPO = {
  'stack.yaml': fx('pandoc.stack.yaml'), 'cabal.project': fx('pandoc.cabal.project'), 'pandoc.cabal': PANDOC,
  'pandoc-cli/pandoc-cli.cabal': CLI, 'pandoc-server/pandoc-server.cabal': SERVER, 'pandoc-lua-engine/pandoc-lua-engine.cabal': LUA,
};
const by = (ds: HackageDeclaration[], n: string) => ds.find((d) => d.name === n);

describe('readStackYaml (pandoc stack.yaml)', () => {
  const s = readStackYaml('stack.yaml', fx('pandoc.stack.yaml'));
  it('resolver, local packages, versioned extra-deps (sorted) and git extra-deps', () => {
    expect(s.resolver).toBe('lts-24.66');
    expect(s.packages).toEqual(['.', 'pandoc-cli', 'pandoc-lua-engine', 'pandoc-server']);
    expect(s.hackage).toHaveLength(30);
    expect(s.hackage).toContainEqual({ name: 'skylighting', version: '0.15.0.1' });
    expect(s.hackage).toContainEqual({ name: 'hslua-module-zip', version: '1.2.1' });
    expect(s.hackage.map((p) => p.name)).toEqual([...s.hackage.map((p) => p.name)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
    expect(s.git).toEqual([
      { repository: 'https://github.com/jgm/texmath.git', commit: 'a969e8b2954434a88090051b59beb66c499b7820', subdirs: [] },
      { repository: 'https://github.com/jgm/commonmark-hs.git', commit: '36c8663d1536f7b096ddc6660678f1147d37f219', subdirs: ['commonmark'] },
    ]);
  });
  it('other spellings: `snapshot:`, `hackage:` objects, revision/hash suffixes, github:, local paths and archives skipped; default packages is "."', () => {
    const y = 'snapshot: nightly-2026-11-27\nextra-deps:\n- aeson-2.2.3.0@rev:1\n- hackage: warp-3.4.9@sha256:abc,123\n- ./vendor/foo\n- url: https://x/y.tar.gz\n- github: owner/repo\n  commit: deadbeef\n';
    expect(readStackYaml('stack.yaml', y)).toEqual({
      resolver: 'nightly-2026-11-27', packages: ['.'],
      hackage: [{ name: 'aeson', version: '2.2.3.0' }, { name: 'warp', version: '3.4.9' }],
      git: [{ repository: 'https://github.com/owner/repo', commit: 'deadbeef', subdirs: [] }],
    });
    expect(readStackYaml('stack.yaml', '')).toEqual({ packages: ['.'], hackage: [], git: [] });
  });
  it('malformed YAML or a non-mapping throws HackageManifestError', () => {
    expect(() => readStackYaml('stack.yaml', 'a: [')).toThrow(HackageManifestError);
    expect(() => readStackYaml('stack.yaml', '- a')).toThrow(HackageManifestError);
  });
});

describe('readCabalProject (pandoc cabal.project)', () => {
  it('packages over continuation lines; only top-level source-repository-package stanzas (the wasm32 ones are conditional)', () => {
    expect(readCabalProject('cabal.project', fx('pandoc.cabal.project'))).toEqual({
      packages: ['.', 'pandoc-lua-engine', 'pandoc-server', 'pandoc-cli'],
      git: [
        { repository: 'https://github.com/jgm/texmath.git', commit: 'a969e8b2954434a88090051b59beb66c499b7820', subdirs: [] },
        { repository: 'https://github.com/jgm/commonmark-hs.git', commit: '36c8663d1536f7b096ddc6660678f1147d37f219', subdirs: ['commonmark'] },
      ],
    });
  });
  it('comma-separated packages and optional-packages', () => {
    expect(readCabalProject('cabal.project', 'packages: a, b/c.cabal\noptional-packages: vendor/*\n').packages).toEqual(['a', 'b/c.cabal', 'vendor/*']);
  });
  it('gitPinPackageNames: subdirs, else the repository name without .git', () => {
    expect(gitPinPackageNames({ repository: 'https://github.com/jgm/texmath.git', commit: 'x', subdirs: [] })).toEqual(['texmath']);
    expect(gitPinPackageNames({ repository: 'https://github.com/jgm/commonmark-hs.git', commit: 'x', subdirs: ['commonmark', 'commonmark-extensions/'] })).toEqual(['commonmark', 'commonmark-extensions']);
  });
});

describe('resolveCabalProject', () => {
  it('pandoc: the root holds the project files; stack.yaml extra-deps pin, git packages and local package dirs are known', () => {
    const ctx = resolveCabalProject('pandoc-cli/pandoc-cli.cabal', repo(PANDOC_REPO))!;
    expect(ctx.root).toBe('');
    expect(ctx.sources).toEqual(['cabal.project', 'stack.yaml']);
    expect(ctx.resolver).toBe('lts-24.66');
    expect(ctx.locked.get('skylighting')).toBe('0.15.0.1');
    expect(ctx.locked.has('JuicyPixels')).toBe(false); // a snapshot package: not resolvable from files
    expect([...ctx.gitPackages.keys()].sort()).toEqual(['commonmark', 'texmath']);
    expect(ctx.localDirs).toEqual(['', 'pandoc-cli', 'pandoc-lua-engine', 'pandoc-server']);
  });
  it('a freeze wins over stack.yaml (cabal builds from the freeze)', () => {
    const ctx = resolveCabalProject('pandoc.cabal', repo({ ...PANDOC_REPO, 'cabal.project.freeze': 'constraints: any.skylighting ==0.14.7, any.JuicyPixels ==3.3.10\n' }))!;
    expect(ctx.locked.get('skylighting')).toBe('0.14.7');
    expect(ctx.locked.get('JuicyPixels')).toBe('3.3.10');
  });
  it('stack.yaml is the source of stack.yaml.lock: its pin wins over a stale lock; the lock adds what stack.yaml lacks', () => {
    const lock = 'packages:\n- completed:\n    hackage: skylighting-0.14.0@sha256:x,1\n  original:\n    hackage: skylighting-0.14.0\n- completed:\n    hackage: extra-1.8@sha256:y,2\n  original:\n    hackage: extra-1.8\n';
    const ctx = resolveCabalProject('pandoc.cabal', repo({ ...PANDOC_REPO, 'stack.yaml.lock': lock }))!;
    expect(ctx.locked.get('skylighting')).toBe('0.15.0.1');
    expect(ctx.locked.get('extra')).toBe('1.8');
  });
  it('the nearest directory with a project file is the root; none at all gives undefined', () => {
    expect(resolveCabalProject('sub/x/x.cabal', repo({ 'sub/stack.yaml': 'packages: [x]\n', 'stack.yaml': 'packages: [sub]\n' }))?.root).toBe('sub');
    expect(resolveCabalProject('sub/x/x.cabal', repo({ 'sub/stack.yaml': 'packages: [x]\n' }))?.localDirs).toEqual(['sub/x']);
    expect(resolveCabalProject('x.cabal', repo({ 'x.cabal': PANDOC }))).toBeUndefined();
  });
  it('glob package entries expand through listDirs; remote tarballs and paths leaving the project are ignored', () => {
    const files = repo({ 'cabal.project': 'packages: libs/*\n           ../outside\n           https://example.org/p-1.0.tar.gz\n', 'libs/a/a.cabal': '', 'libs/b/b.cabal': '' });
    expect(resolveCabalProject('libs/a/a.cabal', files)?.localDirs).toEqual(['libs/a', 'libs/b']);
  });
});

describe('HackageAdapter.parseManifestWithFiles', () => {
  it('pandoc-cli.cabal: local packages are first-party, stack extra-deps resolve, git packages are nonRegistry and never resolved', () => {
    const ds: HackageDeclaration[] = adapter().parseManifestWithFiles('pandoc-cli/pandoc-cli.cabal', CLI, repo(PANDOC_REPO));
    expect(ds.map((d) => d.name)).toEqual(['base', 'commonmark', 'skylighting', 'texmath', 'text']);
    expect(by(ds, 'skylighting')).toEqual({ name: 'skylighting', constraint: '', resolved: '0.15.0.1', direct: true, manifestPath: 'pandoc-cli/pandoc-cli.cabal', scope: 'runtime' });
    expect(by(ds, 'texmath')).toMatchObject({ nonRegistry: true });
    expect(by(ds, 'texmath')?.resolved).toBeUndefined();
    expect(by(ds, 'commonmark')).toMatchObject({ nonRegistry: true, constraint: '>= 0.2' });
    expect(by(ds, 'text')?.resolved).toBeUndefined(); // snapshot package
  });
  it('pandoc.cabal (root package): other local packages are found from the packages: directories', () => {
    const ds = adapter().parseManifestWithFiles('pandoc-server/pandoc-server.cabal', SERVER, repo(PANDOC_REPO));
    expect(ds.map((d) => d.name)).toEqual(['base', 'doctemplates']);
    expect(by(ds, 'doctemplates')?.resolved).toBe('0.11.1');
  });
  it('a git package is never resolved, even when the freeze pins it (its version names a commit)', () => {
    const ds = adapter().parseManifestWithFiles('pandoc.cabal', PANDOC, repo({ ...PANDOC_REPO, 'cabal.project.freeze': 'constraints: any.texmath ==0.12.10.3, any.JuicyPixels ==3.3.9\n' }));
    expect(by(ds, 'texmath')).toMatchObject({ nonRegistry: true });
    expect(by(ds, 'texmath')?.resolved).toBeUndefined();
    expect(by(ds, 'JuicyPixels')?.resolved).toBe('3.3.9');
  });
  it('constructor localPackages still apply', () => {
    expect(adapter(['skylighting']).parseManifestWithFiles('pandoc-cli/pandoc-cli.cabal', CLI, repo(PANDOC_REPO)).map((d) => d.name)).not.toContain('skylighting');
  });
  it('without files, without a project file, or for a lock/freeze: same as parseManifest', () => {
    const a = adapter();
    expect(a.parseManifestWithFiles('pandoc.cabal', PANDOC)).toEqual(a.parseManifest('pandoc.cabal', PANDOC));
    expect(a.parseManifestWithFiles('pandoc.cabal', PANDOC, repo({ 'pandoc.cabal': PANDOC }))).toEqual(a.parseManifest('pandoc.cabal', PANDOC));
    const freeze = 'constraints: any.aeson ==2.2.3.0\n';
    expect(a.parseManifestWithFiles('cabal.project.freeze', freeze, repo(PANDOC_REPO))).toEqual(a.parseManifest('cabal.project.freeze', freeze));
  });
  it('never reads outside the project', () => {
    const files = repo({ 'cabal.project': 'packages: ../evil\n', 'x.cabal': PANDOC });
    adapter().parseManifestWithFiles('x.cabal', PANDOC, files);
    expect(files.reads.some((p) => p.includes('..'))).toBe(false);
  });
  it('is deterministic', () => {
    const run = () => JSON.stringify(adapter().parseManifestWithFiles('pandoc-cli/pandoc-cli.cabal', CLI, repo(PANDOC_REPO)));
    expect(run()).toBe(run());
  });
});
