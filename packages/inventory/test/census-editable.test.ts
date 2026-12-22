/**
 * A directory installed as a local path project (`-e ./dir`, `./dir`, `file:./dir`, pip-tools `-e file:dir`,
 * lockfile directory sources) by a read requirements/lock file is covered: its pyproject.toml/setup.py/setup.cfg is not
 * a "manifest without a lock" gap, and the census reports a note naming the covering file instead.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { Asset, Sbom } from '@cvecatcher/contracts';
import { censusGaps, manifestCensus, requirementLocalPath, type CensusCoverage } from '../src/census.js';

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});
async function tree(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'vc-census-editable-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, rel)), { recursive: true });
    await writeFile(join(root, rel), content);
  }
  return root;
}
const asset = (name: string, manifestPath: string): Asset => ({
  id: `${name}@${manifestPath}`, tenantId: 't', kind: 'package', ecosystem: 'pypi', name, version: '1.0.0', purl: `pkg:pypi/${name}@1.0.0`,
  location: { targetId: 'tg', manifestPath, direct: true },
});
const sbom = (components: Asset[]): Sbom => ({
  id: 's', tenantId: 't', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-11-28T00:00:00Z', generator: { name: 'cdxgen', version: '12.9.2' }, sourceRevision: 'abc', components,
});
const PYPROJECT = '[project]\nname = "core"\ndependencies = ["requests>=2", "pydantic"]\n';
const SETUP_PY = 'from setuptools import setup\nsetup(name="x", install_requires=["flask", "click"])\n';

async function run(files: Record<string, string>, components: Asset[]) {
  const covered: CensusCoverage[] = [];
  const root = await tree(files);
  const gaps = censusGaps(await manifestCensus(sbom(components), { root, onCovered: (c) => covered.push(c) }));
  return { gaps, covered };
}
const pyprojectGap = (path: string) => `${path}: pyproject.toml dependencies (PyPI) is not inventoried by cvecatcher (2 entries)`;

describe('requirementLocalPath', () => {
  it.each([
    ['-e ./superset-core', './superset-core'],
    ['--editable ./pkg', './pkg'],
    ['--editable=./pkg', './pkg'],
    ['-e .', '.'],
    ['-e ./superset-extensions-cli[test]', './superset-extensions-cli'],
    ['./libs/a', './libs/a'],
    ['../shared  # local lib', '../shared'],
    ['-e file:superset-core', 'superset-core'],
    ['-e file:./sub%20dir', './sub dir'],
    ['file:./libs/b#egg=b', './libs/b'],
    ['core @ file:./core', './core'],
    ['-e .\\libs\\win', './libs/win'],
    ['./pkg ; python_version >= "3.9"', './pkg'],
    ['-e ./pkg#egg=pkg', './pkg'],
    ['-e pkgdir', 'pkgdir'],
  ])('%s -> %s', (line, want) => {
    expect(requirementLocalPath(line)).toBe(want);
  });

  it.each([
    'requests==2.32.4',
    'requests',
    '-r base.txt',
    '-c constraints.txt',
    '--hash=sha256:abc',
    '-e git+https://github.com/a/b.git#egg=b',
    'git+https://github.com/a/b.git',
    'b @ git+https://github.com/a/b.git',
    'b @ https://example.com/b-1.0.tar.gz',
    '-e file:///home/u/superset-core',
    '-e /abs/path',
    '-e C:\\work\\pkg',
    '-e ~/pkg',
    '# -e ./commented',
    '',
  ])('%s -> not a local path', (line) => {
    expect(requirementLocalPath(line)).toBeUndefined();
  });
});

describe('manifestCensus: local path installs cover their directory', () => {
  it('an editable relative path (pip-compile layout: requirements/ resolved against the root) covers that pyproject.toml, with a note', async () => {
    const { gaps, covered } = await run({
      'requirements/base.txt': '# via pip-compile\n-e ./core\nrequests==2.32.4\n',
      'core/pyproject.toml': PYPROJECT,
      'other/pyproject.toml': PYPROJECT,
    }, [asset('requests', 'requirements/base.txt')]);
    expect(gaps).toEqual([pyprojectGap('other/pyproject.toml')]);
    expect(covered).toEqual([{
      rule: 'unrecognised:pyproject.toml', relPath: 'core/pyproject.toml', coveredBy: ['requirements/base.txt'],
      note: 'core/pyproject.toml: covered by requirements/base.txt, which installs core/ as a local path project; its dependencies are pinned there',
    }]);
  });

  it('names every covering file, sorted', async () => {
    const { gaps, covered } = await run({
      'requirements/development.txt': '-e ./core\nrequests==2.32.4\n',
      'requirements/base.txt': '-e file:core\nrequests==2.32.4\n',
      'core/pyproject.toml': PYPROJECT,
    }, [asset('requests', 'requirements/base.txt'), asset('requests', 'requirements/development.txt')]);
    expect(gaps).toEqual([]);
    expect(covered.map((c) => c.coveredBy)).toEqual([['requirements/base.txt', 'requirements/development.txt']]);
  });

  it('a nested directory, relative to the requirements file, covers setup.py and setup.cfg too; only that directory, not its subdirectories', async () => {
    const { gaps, covered } = await run({
      'services/api/requirements.txt': './libs/auth\nflask==3.0.0\n',
      'services/api/libs/auth/setup.py': SETUP_PY,
      'services/api/libs/auth/plugins/x/pyproject.toml': PYPROJECT,
    }, [asset('flask', 'services/api/requirements.txt')]);
    expect(covered.map((c) => c.relPath)).toEqual(['services/api/libs/auth/setup.py']);
    expect(gaps).toEqual([pyprojectGap('services/api/libs/auth/plugins/x/pyproject.toml')]);
  });

  it('a path escaping the checkout is ignored (../ above the root, absolute, file://)', async () => {
    const { gaps, covered } = await run({
      'requirements.txt': '-e ../outside/core\n-e ../../core\n-e /core\n-e file:///core\nrequests==2.32.4\n',
      'core/pyproject.toml': PYPROJECT,
    }, [asset('requests', 'requirements.txt')]);
    expect(covered).toEqual([]);
    expect(gaps).toEqual([pyprojectGap('core/pyproject.toml')]);
  });

  it('a `../` that stays inside the checkout is followed', async () => {
    const { covered } = await run({
      'app/requirements.txt': '-e ../core\nrequests==2.32.4\n',
      'core/pyproject.toml': PYPROJECT,
    }, [asset('requests', 'app/requirements.txt')]);
    expect(covered.map((c) => c.relPath)).toEqual(['core/pyproject.toml']);
  });

  it('Windows separators (CRLF, backslashes) are understood', async () => {
    const { gaps, covered } = await run({
      'requirements.txt': '-e .\\libs\\core\r\nrequests==2.32.4\r\n',
      'libs/core/pyproject.toml': PYPROJECT,
    }, [asset('requests', 'requirements.txt')]);
    expect(gaps).toEqual([]);
    expect(covered.map((c) => c.relPath)).toEqual(['libs/core/pyproject.toml']);
  });

  it('`-e git+https://...` is not a directory: the census is unchanged', async () => {
    const { gaps, covered } = await run({
      'requirements.txt': '-e git+https://github.com/a/core.git#egg=core\nrequests==2.32.4\n',
      'core/pyproject.toml': PYPROJECT,
    }, [asset('requests', 'requirements.txt')]);
    expect(covered).toEqual([]);
    expect(gaps).toEqual([pyprojectGap('core/pyproject.toml')]);
  });

  it('a requirements file no component came from (not read) covers nothing', async () => {
    const { gaps, covered } = await run({
      'requirements.txt': '-e ./core\n',
      'core/pyproject.toml': PYPROJECT,
    }, []);
    expect(covered).toEqual([]);
    expect(gaps).toEqual([pyprojectGap('core/pyproject.toml')]);
  });

  it('a path to a directory with no Python project file covers nothing', async () => {
    const { gaps, covered } = await run({
      'requirements/base.txt': '-e ./docs\nrequests==2.32.4\n',
      'docs/pyproject.toml.bak': PYPROJECT,
      'core/pyproject.toml': PYPROJECT,
    }, [asset('requests', 'requirements/base.txt')]);
    expect(covered).toEqual([]);
    expect(gaps).toEqual([pyprojectGap('core/pyproject.toml')]);
  });

  it('lockfile directory sources (uv, Pipenv, Poetry, PDM) cover too; lockfiles attribute to their sibling manifest', async () => {
    const { gaps, covered } = await run({
      'uv/uv.lock': '[[package]]\nname = "a"\nsource = { editable = "packages/a" }\n',
      'uv/pyproject.toml': PYPROJECT,
      'uv/packages/a/pyproject.toml': PYPROJECT,
      'pipenv/Pipfile.lock': JSON.stringify({ default: { b: { editable: true, path: './libs\\b' } } }),
      'pipenv/libs/b/setup.py': SETUP_PY,
      'poetry/poetry.lock': '[[package]]\nname = "c"\n\n[package.source]\ntype = "directory"\nurl = "c"\n',
      'poetry/c/pyproject.toml': PYPROJECT,
      'pdm/pdm.lock': '[[package]]\nname = "d"\npath = "./d"\n',
      'pdm/d/pyproject.toml': PYPROJECT,
    }, [asset('x', 'uv/pyproject.toml'), asset('y', 'pipenv/Pipfile.lock'), asset('z', 'poetry/pyproject.toml'), asset('w', 'pdm/pdm.lock')]);
    expect(gaps).toEqual([]);
    expect(covered.map((c) => `${c.relPath} <- ${c.coveredBy.join(',')}`)).toEqual([
      'pdm/d/pyproject.toml <- pdm/pdm.lock',
      'pipenv/libs/b/setup.py <- pipenv/Pipfile.lock',
      'poetry/c/pyproject.toml <- poetry/poetry.lock',
      'uv/packages/a/pyproject.toml <- uv/uv.lock',
    ]);
  });

  it('is deterministic', async () => {
    const files = {
      'requirements/b.txt': '-e ./core\n-e ./cli[test]\nrequests==2.32.4\n',
      'requirements/a.txt': '-e ./cli\nrequests==2.32.4\n',
      'core/pyproject.toml': PYPROJECT,
      'cli/setup.cfg': '[options]\ninstall_requires =\n    click\n',
    };
    const components = [asset('requests', 'requirements/b.txt'), asset('requests', 'requirements/a.txt')];
    const a = await run(files, components);
    const b = await run(files, [...components].reverse());
    expect(a).toEqual(b);
    expect(a.covered.map((c) => `${c.relPath} <- ${c.coveredBy.join(',')}`)).toEqual([
      'cli/setup.cfg <- requirements/a.txt,requirements/b.txt',
      'core/pyproject.toml <- requirements/b.txt',
    ]);
  });
});
