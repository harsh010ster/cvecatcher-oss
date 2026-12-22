import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import type { LockfileDeclaration, ManifestFiles } from '../../src/npm/index.js';
import { isPylockFile, isPypiLockfile, parsePylock, parsePypiLockfile, parsePypiManifestWithFiles, pylockMarkerScope, PypiAdapter } from '../../src/pypi/index.js';

const repo = (files: Record<string, string>): ManifestFiles => ({ read: (p) => files[p], listDirs: () => [] });
const rows = (ds: LockfileDeclaration[]) => ds.map((d) => `${d.manifestPath}|${d.name}@${d.resolved}|${d.direct ? 'direct' : 'transitive'}|${d.scope ?? '-'}${d.nonRegistry ? '|nonRegistry' : ''}`);

// PEP 751 as written by Pipenv (dogfood pipenv) plus the source kinds the spec allows.
const PYLOCK = `lock-version = "1.0"
environments = []
extras = ["crypto"]
dependency-groups = ["dev", "test"]
default-groups = ["default"]
created-by = "pipenv"

[[packages]]
name = "requests"
version = "2.32.4"
marker = "('default' in dependency_groups) or ('dev' in dependency_groups)"
index = "https://pypi.org/simple/"
dependencies = [{ name = "urllib3" }, { name = "certifi" }]
wheels = [
    {name = "requests-2.32.4-py3-none-any.whl", url = "https://files.pythonhosted.org/r.whl", hashes = {sha256 = "aa"}},
]

[[packages]]
name = "urllib3"
version = "2.5.0"
marker = "(('default' in dependency_groups) and (python_version >= '3.9')) or (('dev' in dependency_groups) and (python_version >= '3.9'))"
index = "https://pypi.org/simple/"

[[packages.wheels]]
name = "urllib3-2.5.0-py3-none-any.whl"
url = "https://files.pythonhosted.org/u.whl"
hashes = {sha256 = "bb"}

[[packages]]
name = "certifi"
version = "2026.10.19"
index = "https://pypi.org/simple/"

[[packages]]
name = "Pytest"
version = "8.4.1"
marker = "'dev' in dependency_groups or 'test' in dependency_groups"
index = "https://pypi.org/simple/"

[[packages]]
name = "cryptography"
version = "45.0.0"
marker = "'crypto' in extras"
index = "https://pypi.org/simple/"

[[packages]]
name = "forked"
version = "1.0.0"
marker = "'dev' in dependency_groups"
[packages.vcs]
type = "git"
url = "https://github.com/example/forked.git"
commit-id = "0123456789abcdef"

[[packages]]
name = "myproject"
version = "0.1.0"
[packages.directory]
path = "."
editable = true

[[packages]]
name = "noversion"
[packages.archive]
url = "https://example.com/noversion.tar.gz"
hashes = {sha256 = "cc"}
`;

const PIPFILE = `[packages]
requests = ">=2.32"

[dev-packages]
pytest = "*"
forked = {git = "https://github.com/example/forked.git"}
`;

describe('PEP 751 pylock.toml', () => {
  it('recognizes pylock.toml and pylock.<name>.toml', () => {
    expect(isPylockFile('pylock.toml')).toBe(true);
    expect(isPylockFile('svc/pylock.dev.toml')).toBe(true);
    expect(isPylockFile('pylock.a.b.toml')).toBe(false);
    expect(isPylockFile('pyproject.toml')).toBe(false);
    expect(isPypiLockfile('x/uv.lock')).toBe(true);
    expect(new PypiAdapter({} as never, {} as never).lockfileNames.has('pylock.toml')).toBe(true);
  });

  it('lists every versioned package with direct from the sibling Pipfile and scope from markers', () => {
    expect(rows(parsePylock('pylock.toml', PYLOCK, repo({ Pipfile: PIPFILE })))).toEqual([
      'pylock.toml|certifi@2026.10.19|transitive|runtime',
      'pylock.toml|cryptography@45.0.0|transitive|optional',
      'pylock.toml|forked@1.0.0|direct|development|nonRegistry',
      'pylock.toml|pytest@8.4.1|direct|development',
      'pylock.toml|requests@2.32.4|direct|runtime',
      'pylock.toml|urllib3@2.5.0|transitive|runtime',
    ]);
  });

  it('falls back to pyproject.toml, and is all-transitive without a sibling manifest', () => {
    const pyproject = '[project]\nname = "x"\ndependencies = ["cryptography>=44"]\n';
    const viaPyproject = parsePypiLockfile('app/pylock.toml', PYLOCK, repo({ 'app/pyproject.toml': pyproject }));
    expect(viaPyproject.filter((d) => d.direct).map((d) => d.name)).toEqual(['cryptography']);
    expect(parsePylock('pylock.toml', PYLOCK).every((d) => !d.direct)).toBe(true);
  });

  it('is reachable through parseManifest / parseManifestWithFiles and is deterministic', () => {
    const a = new PypiAdapter({} as never, {} as never);
    expect(a.parseManifest('pylock.toml', PYLOCK)).toEqual(parsePylock('pylock.toml', PYLOCK));
    expect(canonicalJson(parsePypiManifestWithFiles('pylock.toml', PYLOCK, repo({ Pipfile: PIPFILE }))))
      .toBe(canonicalJson(a.parseLockfile('pylock.toml', PYLOCK, repo({ Pipfile: PIPFILE }))));
  });

  it('rejects invalid TOML with a ManifestParseError', () => {
    expect(() => parsePylock('pylock.toml', '[[packages]\nname = ')).toThrow(/pylock\.toml/);
  });
});

describe('pylockMarkerScope', () => {
  const s = (m?: string) => pylockMarkerScope(m, ['default'], ['dev', 'test'], ['crypto']);
  it('maps markers to usage scope', () => {
    expect(s(undefined)).toBe('runtime');
    expect(s("python_version >= '3.9'")).toBe('runtime');
    expect(s("'default' in dependency_groups")).toBe('runtime');
    expect(s("('dev' in dependency_groups) and (python_version >= '3.10')")).toBe('development');
    expect(s("'crypto' in extras and sys_platform == \"linux\"")).toBe('optional');
    expect(s("'dev' not in dependency_groups")).toBe('runtime');
    expect(s("'nope' in dependency_groups")).toBeUndefined();
    expect(s("'dev' in dependency_groups and ((")).toBeUndefined();
  });
});
