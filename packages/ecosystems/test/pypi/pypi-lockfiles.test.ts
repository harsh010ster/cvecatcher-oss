import { describe, expect, it } from 'vitest';
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { declaredPythonDeps, isDevRequirementsFile, parsePypiLockfile, parseRequirementsTxt } from '../../src/pypi/index.js';
import type { LockfileDeclaration, ManifestFiles } from '../../src/npm/index.js';

const repo = (files: Record<string, string>): ManifestFiles => ({ read: (p) => files[p], listDirs: () => [] });
const rows = (ds: LockfileDeclaration[]) => ds.map((d) => `${d.manifestPath}|${d.name}@${d.resolved}|${d.direct ? 'direct' : 'transitive'}|${d.scope ?? '-'}${d.nonRegistry ? '|nonRegistry' : ''}`);

const UV_LOCK = `version = 1
requires-python = ">=3.11"

[[package]]
name = "asgiref"
version = "3.8.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "Django"
version = "5.2.1"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "asgiref" },
    { name = "sqlparse" },
]

[[package]]
name = "paperless-ngx"
version = "3.5.1"
source = { virtual = "." }
dependencies = [
    { name = "django" },
]

[package.optional-dependencies]
postgres = [
    { name = "psycopg-c", version = "3.3.8", source = { url = "https://github.com/x/psycopg_c-3.3.8.whl" } },
]

[package.dev-dependencies]
testing = [
    { name = "pytest" },
]

[package.metadata]
requires-dist = [{ name = "django", specifier = "~=5.2.1" }]

[[package]]
name = "pluggy"
version = "1.5.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "psycopg-c"
version = "3.3.8"
source = { url = "https://github.com/x/psycopg_c-3.3.8.whl" }

[[package]]
name = "pytest"
version = "8.3.4"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "pluggy" }]

[[package]]
name = "sqlparse"
version = "0.5.3"
source = { registry = "https://pypi.org/simple" }
`;

describe('uv.lock (dogfood paperless-ngx: no PyPI direct dependencies, dev groups not development)', () => {
  it('the virtual project lists the direct deps; PEP 735 groups = development; extras = optional; url sources flagged', () => {
    expect(rows(parsePypiLockfile('uv.lock', UV_LOCK))).toEqual([
      'uv.lock|asgiref@3.8.1|transitive|runtime',
      'uv.lock|django@5.2.1|direct|runtime',
      'uv.lock|pluggy@1.5.0|transitive|development',
      'uv.lock|psycopg-c@3.3.8|direct|optional|nonRegistry',
      'uv.lock|pytest@8.3.4|direct|development',
      'uv.lock|sqlparse@0.5.3|transitive|runtime',
    ]);
    expect(parsePypiLockfile('uv.lock', UV_LOCK).find((d) => d.name === 'django')?.constraint).toBe('~=5.2.1');
  });

  it('uv workspace members declare on their own pyproject.toml', () => {
    const lock = `version = 1
[[package]]
name = "api"
version = "0.1.0"
source = { editable = "services/api" }
dependencies = [{ name = "requests" }]

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
`;
    expect(rows(parsePypiLockfile('uv.lock', lock))).toEqual(['services/api/pyproject.toml|requests@2.32.3|direct|runtime']);
  });
});

describe('poetry.lock / pdm.lock with pyproject.toml', () => {
  it('poetry: direct from pyproject; groups/category give the scope', () => {
    const pyproject = `[tool.poetry.dependencies]
python = "^3.11"
requests = "^2.31"

[tool.poetry.group.dev.dependencies]
pytest = "^8"
`;
    const lock = `[[package]]
name = "requests"
version = "2.31.0"
groups = ["main"]

[package.dependencies]
urllib3 = ">=1.21.1,<3"

[[package]]
name = "urllib3"
version = "2.2.1"
groups = ["main"]

[[package]]
name = "pytest"
version = "8.3.4"
category = "dev"

[[package]]
name = "mylib"
version = "0.1.0"
groups = ["main"]

[package.source]
type = "git"
url = "https://github.com/x/mylib.git"
`;
    expect(rows(parsePypiLockfile('svc/poetry.lock', lock, repo({ 'svc/pyproject.toml': pyproject })))).toEqual([
      'svc/poetry.lock|mylib@0.1.0|transitive|runtime|nonRegistry',
      'svc/poetry.lock|pytest@8.3.4|direct|development',
      'svc/poetry.lock|requests@2.31.0|direct|runtime',
      'svc/poetry.lock|urllib3@2.2.1|transitive|runtime',
    ]);
    // without the pyproject.toml nothing is direct
    expect(parsePypiLockfile('svc/poetry.lock', lock).every((d) => !d.direct)).toBe(true);
  });

  it('pdm: groups other than "default" are development', () => {
    const lock = `[[package]]
name = "flask"
version = "3.0.0"
groups = ["default"]
dependencies = ["werkzeug>=3.0.0"]

[[package]]
name = "werkzeug"
version = "3.0.1"
groups = ["default"]

[[package]]
name = "ruff"
version = "0.4.0"
groups = ["lint"]
`;
    const pyproject = `[project]\ndependencies = ["flask>=3"]\n[tool.pdm.dev-dependencies]\nlint = ["ruff"]\n`;
    expect(rows(parsePypiLockfile('pdm.lock', lock, repo({ 'pyproject.toml': pyproject })))).toEqual([
      'pdm.lock|flask@3.0.0|direct|runtime',
      'pdm.lock|ruff@0.4.0|direct|development',
      'pdm.lock|werkzeug@3.0.1|transitive|runtime',
    ]);
  });
});

describe('Pipfile.lock (brief WP-31: Pipfile dev-packages are development)', () => {
  it('direct from the Pipfile; default = runtime, develop-only = development', () => {
    const lock = JSON.stringify({
      _meta: { hash: { sha256: 'x' } },
      default: { django: { version: '==4.2.0' }, sqlparse: { version: '==0.4.4' }, mylib: { git: 'https://github.com/x/mylib.git', ref: 'abc' } },
      develop: { pytest: { version: '==8.0.0' }, sqlparse: { version: '==0.4.4' }, iniconfig: { version: '==2.0.0' } },
    });
    const pipfile = `[packages]\nDjango = "==4.2.0"\n\n[dev-packages]\npytest = "*"\n`;
    expect(rows(parsePypiLockfile('Pipfile.lock', lock, repo({ Pipfile: pipfile })))).toEqual([
      'Pipfile.lock|django@4.2.0|direct|runtime',
      'Pipfile.lock|iniconfig@2.0.0|transitive|development',
      'Pipfile.lock|pytest@8.0.0|direct|development',
      'Pipfile.lock|sqlparse@0.4.4|transitive|runtime',
    ]);
  });
});

describe('declared Python dependencies', () => {
  it('reads PEP 621, extras, PEP 735 groups, Poetry groups, Pipfile sections; strongest section wins', () => {
    const py = `[project]
dependencies = ["Django>=4.2", "requests"]
[project.optional-dependencies]
pg = ["psycopg>=3", "requests[socks]"]
[dependency-groups]
testing = ["pytest>=8", { include-group = "lint" }]
lint = ["ruff"]
`;
    expect(declaredPythonDeps('pyproject.toml', py).map((d) => `${d.name}:${d.field}`)).toEqual([
      'django:dependencies', 'psycopg:optionalDependencies', 'pytest:devDependencies', 'requests:dependencies', 'ruff:devDependencies',
    ]);
  });
});

describe('requirements files (dogfood DefectDojo)', () => {
  it('development requirement files carry scope development', () => {
    for (const p of ['requirements-dev.txt', 'dev-requirements.txt', 'requirements_test.in', 'requirements-lint.txt', 'requirements/docs.txt', 'requirements/dev-extra.in'])
      expect(isDevRequirementsFile(p), p).toBe(true);
    for (const p of ['requirements.txt', 'requirements-prod.txt', 'requirements/base.txt', 'requirements-devices.txt']) expect(isDevRequirementsFile(p), p).toBe(false);
    const [d] = parseRequirementsTxt('requirements-dev.txt', 'vcrpy==6.0.1\n') as (ManifestDeclaration & { scope?: string })[];
    expect(d?.scope).toBe('development');
    expect((parseRequirementsTxt('requirements.txt', 'vcrpy==6.0.1\n')[0] as { scope?: string }).scope).toBeUndefined();
  });

  it('an extras-only line next to the pinned requirement is not a second, unversioned declaration', () => {
    expect(parseRequirementsTxt('requirements.txt', 'bleach==6.4.0\nbleach[css]\n').map((d) => `${d.name}${d.constraint}`)).toEqual(['bleach==6.4.0']);
    expect(parseRequirementsTxt('requirements.txt', 'bleach[css]\n').map((d) => d.name)).toEqual(['bleach']);
  });
});
