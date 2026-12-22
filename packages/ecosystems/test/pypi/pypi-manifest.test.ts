import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import { ManifestParseError } from '../../src/npm/index.js';
import { normalizePypiName, parsePep508, parsePypiManifest, parseRequirementsTxt } from '../../src/pypi/index.js';

const fx = (f: string) => readFileSync(fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url)), 'utf8');
const short = (ds: ReturnType<typeof parsePypiManifest>) => ds.map((d) => `${d.direct ? 'D' : 'T'} ${d.name} ${d.constraint}${d.resolved ? ` =${d.resolved}` : ''}`);

describe('PEP 508 / PEP 503 helpers', () => {
  it('normalizes names', () => {
    expect(normalizePypiName('Django_REST.framework')).toBe('django-rest-framework');
    expect(normalizePypiName('typing_extensions')).toBe('typing-extensions');
  });
  it('parses requirement strings', () => {
    expect(parsePep508('requests[socks, security] >= 2.25 , < 3 ; python_version >= "3.8"')).toEqual({
      name: 'requests', extras: ['security', 'socks'], specifier: '>=2.25,<3', marker: 'python_version >= "3.8"',
    });
    expect(parsePep508('urllib3 (>=1.26)')?.specifier).toBe('>=1.26');
    expect(parsePep508('pkg @ https://x/y.whl ; os_name == "nt"')).toEqual({ name: 'pkg', extras: [], specifier: '@ https://x/y.whl', marker: 'os_name == "nt"' });
    expect(parsePep508('numpy')?.specifier).toBe('');
    expect(parsePep508('not a requirement!')).toBeNull();
  });
});

describe('parsePypiManifest: requirements*.txt', () => {
  it('parses pip requirement files, skipping options, URLs and local paths', () => {
    const P = 'svc/requirements.txt';
    expect(short(parsePypiManifest(P, fx('requirements.txt')))).toEqual([
      'D django >=4.2,<5.0',
      'D flask ~=2.3',
      'D mylib @ https://example.com/mylib-1.0.tar.gz',
      'D numpy ',
      'D pydantic-core >=2.0',
      'D requests ==2.30.0 =2.30.0',
      'D urllib3 >=1.26',
    ]);
    expect(parsePypiManifest(P, fx('requirements.txt')).every((d) => d.manifestPath === P)).toBe(true);
  });
  it('recognizes requirements-dev.txt and requirements/*.txt', () => {
    expect(parsePypiManifest('requirements-dev.txt', 'pytest==8.1.1\n')[0]?.resolved).toBe('8.1.1');
    expect(parsePypiManifest('requirements/prod.in', 'flask\n')).toHaveLength(1);
    expect(parseRequirementsTxt('r.txt', 'a==1.0.*\n')[0]?.resolved).toBeUndefined();
  });
});

describe('parsePypiManifest: pyproject.toml', () => {
  it('reads PEP 621 dependencies, optional dependencies and PEP 735 groups', () => {
    expect(short(parsePypiManifest('pyproject.toml', fx('pyproject.pep621.toml')))).toEqual([
      'D jinja2 ~=3.1',
      'D pytest >=8',
      'D requests >=2.28,<3',
      'D requests-mock ==1.11.0 =1.11.0',
      'D ruff ==0.6.9 =0.6.9',
      'D typing-extensions ',
    ]);
  });

  it('reads Poetry dependencies and groups, with poetry.lock for resolved and transitive versions', () => {
    const decls = parsePypiManifest('api/pyproject.toml', fx('pyproject.poetry.toml'), { path: 'api/poetry.lock', content: fx('poetry.lock') });
    expect(short(decls)).toEqual([
      'T asgiref >=3.6.0,<4 =3.8.1',
      'D black *',
      'T certifi >=2017.4.17 =2024.2.2',
      'D django >=4.2,<5.0 =4.2.11',
      'D internal-lib @ https://github.com/acme/internal-lib.git',
      'D numpy <1.25 || ^1.26',
      'D pytest ^8.0 =8.1.1',
      'D requests ^2.30 =2.30.0',
      'T sqlparse >=0.3.1 =0.5.0',
      'T typing-extensions >=4 =4.11.0',
      'T urllib3 >=1.21.1,<3 =2.0.7',
    ]);
    expect(decls.every((d) => d.manifestPath === 'api/pyproject.toml')).toBe(true);
  });

  it('parses poetry.lock on its own (everything transitive)', () => {
    const decls = parsePypiManifest('poetry.lock', fx('poetry.lock'));
    expect(decls).toHaveLength(8);
    expect(decls.every((d) => !d.direct && d.resolved)).toBe(true);
    expect(decls.find((d) => d.name === 'pytest')?.constraint).toBe('==8.1.1');
  });

  it('accepts uv.lock-shaped lockfiles', () => {
    const uv = [
      'version = 1',
      '[[package]]', 'name = "payments-api"', 'version = "1.0.0"', 'source = { editable = "." }',
      '[[package]]', 'name = "requests"', 'version = "2.31.0"', 'source = { registry = "https://pypi.org/simple" }',
      'dependencies = [{ name = "urllib3" }]',
      '[[package]]', 'name = "urllib3"', 'version = "2.2.1"', 'source = { registry = "https://pypi.org/simple" }',
    ].join('\n');
    expect(short(parsePypiManifest('pyproject.toml', fx('pyproject.pep621.toml'), { path: 'uv.lock', content: uv }))).toContain('D requests >=2.28,<3 =2.31.0');
    expect(short(parsePypiManifest('uv.lock', uv))).toEqual(['T requests ==2.31.0 =2.31.0', 'T urllib3 ==2.2.1 =2.2.1']);
  });

  it('is deterministic', () => {
    const a = parsePypiManifest('pyproject.toml', fx('pyproject.poetry.toml'), { path: 'poetry.lock', content: fx('poetry.lock') });
    const b = parsePypiManifest('pyproject.toml', fx('pyproject.poetry.toml'), { path: 'poetry.lock', content: fx('poetry.lock') });
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });

  it('rejects invalid TOML and unsupported files', () => {
    expect(() => parsePypiManifest('pyproject.toml', '[project\nname = 1')).toThrow(ManifestParseError);
    expect(() => parsePypiManifest('setup.cfg', '')).toThrow(ManifestParseError);
  });
});
