/**
 * Reader-first PyPI inventory names what it cannot check (golden corpus: superset, pipenv, paperless-ngx).
 * Every requirement shape pip accepts either becomes a pinned declaration or a named coverage-gap line, never nothing.
 */
import { describe, expect, it } from 'vitest';
import type { ManifestFiles } from '../../src/npm/index.js';
import {
  parsePypiManifestWithFiles, pypiCoverageGaps, pypiLockfileGaps, PypiAdapter, pythonProjectDependencyCount, pythonProjectGaps,
  requirementsGaps, scanRequirements,
} from '../../src/pypi/index.js';

const repo = (files: Record<string, string>): ManifestFiles => ({ read: (p) => files[p], listDirs: () => [] });
const pinnedNames = (path: string, txt: string, files?: ManifestFiles) =>
  parsePypiManifestWithFiles(path, txt, files).filter((d) => d.resolved && d.role !== 'constraint').map((d) => `${d.name}@${d.resolved}`);

describe('requirements files: every line is pinned or named', () => {
  it('ranges and unversioned names become one sorted gap line (pipenv docs/requirements.txt)', () => {
    const txt = 'imagesize>=1.4.1\nJinja2>=3.1.4\nmyst-parser[linkify]>=4.0.0\n-e .\nrequests>=2.32.0\nurllib3>=2.2.1\nvirtualenv\nidna==3.10\n';
    expect(requirementsGaps('docs/requirements.txt', txt)).toEqual([
      'docs/requirements.txt: PyPI requirements are not a complete lock: dependencies of this package were not checked (idna)',
      'docs/requirements.txt: 6 PyPI requirements are not pinned (version ranges), so the installed versions are unknown and were not checked (imagesize, jinja2, myst-parser, requests, urllib3, virtualenv)',
      'docs/requirements.txt: 1 local or editable projects are not PyPI packages and were not checked; their own dependencies (pyproject.toml, setup.py, setup.cfg) are inventoried only where a lockfile pins them (-e .)',
    ]);
    // The pin is inventoried, not named.
    expect(pinnedNames('docs/requirements.txt', txt)).toEqual(['idna@3.10']);
  });

  it('a range pinned by a -c constraints file is inventoried, not a gap', () => {
    const files = repo({ 'constraints.txt': 'jinja2==3.1.2\nmarkupsafe==2.1.1 ; python_version < "3.8"\n' });
    const txt = '-c constraints.txt\nJinja2>=3.0\nMarkupSafe>=2\n';
    expect(pinnedNames('requirements.txt', txt, files)).toEqual(['jinja2@3.1.2']);
    // markupsafe's only constraint carries an environment marker: not a safe answer, so it stays a named range.
    expect(requirementsGaps('requirements.txt', txt, files)).toEqual([
      'requirements.txt: PyPI requirements are not a complete lock: dependencies of this package were not checked (jinja2)',
      'requirements.txt: 1 PyPI requirements are not pinned (version ranges), so the installed versions are unknown and were not checked (markupsafe)',
    ]);
  });

  it('-r / -c targets that cannot be read are named; remote files are never fetched or printed', () => {
    const files = repo({ 'requirements/common.txt': 'six==1.16.0\n' });
    const txt = '-r requirements/common.txt\n-r requirements/missing.txt\n-c https://user:secret@example.com/c.txt\nsix==1.16.0\n';
    const gaps = requirementsGaps('requirements.txt', txt, files);
    expect(gaps).toEqual([
      'requirements.txt: PyPI requirements are not a complete lock: dependencies of this package were not checked (six)',
      'requirements.txt: 2 -r/-c files could not be read, so the requirements in them were not inventoried (<remote file>, requirements/missing.txt)',
    ]);
    expect(gaps.join('\n')).not.toContain('secret');
    // Without repository access the reader did not follow includes at all: nothing to name yet.
    expect(requirementsGaps('requirements.txt', '-r requirements/missing.txt\n')).toEqual([]);
  });

  it('extras and environment markers on pins are inventoried, not gaps', () => {
    const txt = 'bleach[css]==6.4.0\nbleach[css]\npywin32==306 ; sys_platform == "win32"\nnumpy==1.24.4 ; python_version < "3.9"\nnumpy==1.26.4 ; python_version >= "3.9"\n';
    // Only the not-a-complete-lock line: no pin is named as a range.
    expect(requirementsGaps('requirements.txt', txt)).toEqual(['requirements.txt: PyPI requirements are not a complete lock: dependencies of these 3 packages were not checked (bleach, numpy, pywin32)',]);
    expect(pinnedNames('requirements.txt', txt)).toEqual(['bleach@6.4.0', 'numpy@1.24.4', 'numpy@1.26.4', 'pywin32@306']);
  });

  it('VCS, URL and local requirements are named without URLs, credentials or absolute paths', () => {
    const txt = [
      '-e git+https://token:x-oauth@github.com/acme/lib.git@v1#egg=acme-lib',
      'git+ssh://git@github.com/acme/other.git',
      'flask @ git+https://github.com/pallets/flask.git@main',
      'https://files.example.com/wheels/pkg-1.0-py3-none-any.whl',
      './vendor/localpkg',
      '-e /home/someone/src/thing',
      'file:../sibling#egg=sibling',
      '--index-url https://pypi.example.com/simple',
      '--hash=sha256:abc',
      'six==1.16.0',
    ].join('\n');
    const gaps = requirementsGaps('requirements.txt', txt);
    expect(gaps).toEqual([
      'requirements.txt: PyPI requirements are not a complete lock: dependencies of this package were not checked (six)',
      'requirements.txt: 4 PyPI requirements from VCS or URLs have no registry version and were not checked (a requirement without a name, acme-lib, flask)',
      'requirements.txt: 3 local or editable projects are not PyPI packages and were not checked; their own dependencies (pyproject.toml, setup.py, setup.cfg) are inventoried only where a lockfile pins them (-e <absolute path>, ../sibling, ./vendor/localpkg)',
    ]);
    const all = gaps.join('\n');
    for (const leak of ['token', 'oauth', 'github.com', 'example.com', 'someone', '/home']) expect(all).not.toContain(leak);
    expect(scanRequirements(txt).skipped.map((s) => s.kind)).toEqual(['url', 'url', 'url', 'local', 'editable', 'local']);
  });

  it('compiled files: editable projects are named with their dependencies pinned here; extras are trimmed (superset)', () => {
    const txt = '# This file was autogenerated by uv via the following command:\n#    uv pip compile requirements/development.in -o requirements/development.txt\n'
      + '-e .[development,bigquery]\n    # via -r requirements/development.in\n-e ./superset-core\n    # via apache-superset\nsix==1.16.0\n    # via apache-superset\n';
    expect(requirementsGaps('requirements/development.txt', txt)).toEqual([
      'requirements/development.txt: 2 local or editable projects are not PyPI packages and were not checked; their dependencies are pinned in this file (-e ., -e ./superset-core)',
    ]);
  });

  it('a pip-compile input next to its compiled output is not a gap (its ranges are pinned there)', () => {
    const compiled = '# This file was autogenerated by uv via the following command:\nsix==1.16.0\n    # via -r requirements/base.in\n';
    const input = 'six>=1.0\n-e ./superset-core\n';
    expect(requirementsGaps('requirements/base.in', input, repo({ 'requirements/base.txt': compiled }))).toEqual([]);
    // Without its compiled output (or with a hand-written .txt) the input is the only source: named.
    expect(requirementsGaps('requirements/base.in', input, repo({ 'requirements/base.txt': 'six\n' }))).toHaveLength(2);
  });

  it('names are capped per line and the output is deterministic', () => {
    const txt = Array.from({ length: 14 }, (_, i) => `pkg${String(13 - i).padStart(2, '0')}>=1`).join('\n');
    const a = requirementsGaps('requirements.txt', txt);
    expect(a).toEqual(['requirements.txt: 14 PyPI requirements are not pinned (version ranges), so the installed versions are unknown and were not checked (pkg00, pkg01, pkg02, pkg03, pkg04, pkg05, pkg06, pkg07, pkg08, pkg09, +4 more)']);
    expect(requirementsGaps('requirements.txt', txt.split('\n').reverse().join('\n'))).toEqual(a);
  });
});

describe('lockfiles: packages with no registry release are named', () => {
  it('uv.lock git and URL sources; a version also locked from the registry is checked there (paperless-ngx shape)', () => {
    const lock = `version = 1
[[package]]
name = "paperless-ngx"
version = "2.0.0"
source = { virtual = "." }
dependencies = [{ name = "sqlite-vec" }, { name = "django" }, { name = "stubs" }]

[[package]]
name = "django"
version = "5.2.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "sqlite-vec"
version = "0.1.10+paperless.3"
source = { url = "https://example.com/sqlite_vec-0.1.10-py3-none-any.whl" }

[[package]]
name = "stubs"
version = "0"
source = { git = "https://github.com/acme/stubs?rev=abc#abc" }

[[package]]
name = "psycopg-c"
version = "3.3.8"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "psycopg-c"
version = "3.3.8"
source = { url = "https://example.com/psycopg_c-3.3.8-cp312-cp312-manylinux_2_38_x86_64.whl" }
`;
    expect(pypiLockfileGaps('uv.lock', lock)).toEqual(['uv.lock: 2 PyPI packages from git, URLs or local paths have no registry release and were not checked (sqlite-vec, stubs)']);
    expect(pypiCoverageGaps('uv.lock', lock)).toEqual(pypiLockfileGaps('uv.lock', lock));
    expect(pypiLockfileGaps('uv.lock', lock.replace(/\[\[package\]\]\nname = "sqlite-vec"[\s\S]*$/, ''))).toEqual([]);
  });
});

describe('project manifests without a lockfile (census helper)', () => {
  it('pyproject.toml (PEP 621, groups, Poetry) and Pipfile count their declared dependencies', () => {
    const pyproject = '[project]\nname = "x"\ndependencies = ["requests>=2", "click"]\n[project.optional-dependencies]\nyaml = ["pyyaml>=6"]\n[dependency-groups]\ntest = ["pytest>=8", "requests"]\n';
    expect(pythonProjectDependencyCount('pyproject.toml', pyproject)).toBe(4);
    expect(pythonProjectGaps('tests/fixtures/fake-package/pyproject.toml', pyproject, false)).toEqual([
      'tests/fixtures/fake-package/pyproject.toml: no lockfile pins these 4 PyPI dependencies, so they were not inventoried',
    ]);
    expect(pythonProjectGaps('pyproject.toml', pyproject, true)).toEqual([]);
    expect(pythonProjectDependencyCount('Pipfile', '[packages]\nrequests = "*"\n[dev-packages]\npytest = "*"\n')).toBe(2);
    expect(pythonProjectDependencyCount('pyproject.toml', '[tool.poetry.dependencies]\npython = "^3.11"\ndjango = "^5"\n')).toBe(1);
    // Build-system only: nothing declared, no gap.
    expect(pythonProjectGaps('pyproject.toml', '[build-system]\nrequires = ["setuptools"]\n', false)).toEqual([]);
    expect(pythonProjectDependencyCount('pyproject.toml', 'not = [toml')).toBeUndefined();
  });

  it('setup.cfg install_requires and extras_require (INI multi-line values)', () => {
    const cfg = '[metadata]\nname = fake\n[options]\npackages = find:\ninstall_requires =\n    requests>=2.0\n    six ; python_version < "3"\n[options.extras_require]\ntests =\n    pytest\n    requests\n';
    expect(pythonProjectDependencyCount('setup.cfg', cfg)).toBe(3);
    expect(pythonProjectGaps('pkg/setup.cfg', cfg, false)).toEqual(['pkg/setup.cfg: no lockfile pins these 3 PyPI dependencies, so they were not inventoried']);
  });

  it('setup.py is read statically, never executed; a computed list is named as such', () => {
    const literal = 'from setuptools import setup\nsetup(\n    name="fake",\n    install_requires=["requests>=2.0", "six"],  # comment ]\n    extras_require={"tests": ["pytest", \'requests\']},\n)\n';
    expect(pythonProjectDependencyCount('setup.py', literal)).toBe(3);
    const computed = 'reqs = open("requirements.txt").read().split()\nsetup(name="x", install_requires=reqs)\n';
    expect(pythonProjectDependencyCount('setup.py', computed)).toBeUndefined();
    expect(pythonProjectGaps('setup.py', computed, false)).toEqual(['setup.py: no lockfile pins these PyPI dependencies (computed at build time, not read statically), so they were not inventoried']);
    expect(pythonProjectGaps('setup.py', 'from setuptools import setup\nsetup(name="x")\n', false)).toEqual([]);
  });
});

describe('PypiAdapter.coverageGaps (inventory reconcile hook)', () => {
  const http = { request: async () => ({ status: 404, headers: {}, body: new Uint8Array() }) };
  const scheme = { compare: () => 0, satisfies: () => false, isValid: () => true } as never;

  it('reuses the repository access of the preceding parseManifestWithFiles call for the same file', () => {
    const a = new PypiAdapter(http, scheme);
    const files = repo({ 'constraints.txt': 'jinja2==3.1.2\n' });
    const txt = '-c constraints.txt\njinja2>=3\n';
    a.parseManifestWithFiles('requirements.txt', txt, files);
    // The range is resolved by the constraint (no range gap); the file is still not a complete lock.
    expect(a.coverageGaps('requirements.txt', txt)).toEqual(['requirements.txt: PyPI requirements are not a complete lock: dependencies of this package were not checked (jinja2)',]);
    // Another file (or the same path with other content) gets no repository access: the range is named.
    expect(a.coverageGaps('other/requirements.txt', txt)).toHaveLength(1);
    expect(a.coverageGaps('requirements.txt', `${txt}\n`)).toHaveLength(1);
  });

  it('is empty for files the PyPI readers do not own', () => {
    const a = new PypiAdapter(http, scheme);
    expect(a.coverageGaps('pyproject.toml', '[project]\ndependencies = ["x"]\n')).toEqual([]);
    expect(a.coverageGaps('package.json', '{}')).toEqual([]);
  });
});
