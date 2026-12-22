import { describe, expect, it } from 'vitest';
import { declarationLines, lineLocatorFor } from '../../src/where/lines.js';

const lines = (path: string, text: string) => Object.fromEntries(declarationLines(path, text) ?? new Map());

describe('declaration lines (WP-122, AssetLocation.line)', () => {
  it('package.json: every dependency section, runtime before dev, nested objects skipped', () => {
    const text = [
      '{', '  "name": "app",', '  "scripts": { "lodash": "not a dep" },', '  "dependencies": {', '    "lodash": "^4.17.15",',
      '    "@scope/pkg": "1.0.0"', '  },', '  "devDependencies": {', '    "vitest": "^2",', '    "lodash": "^4"', '  },',
      '  "peerDependencies": { "react": "^18" },', '  "overrides": { "minimist": "1.2.8" }', '}',
    ].join('\n');
    expect(lines('services/payments/package.json', text)).toEqual({ lodash: 5, '@scope/pkg': 6, react: 12, vitest: 9 });
  });

  it('package.json: an npm alias also declares the real package', () => {
    expect(lines('package.json', '{\n  "devDependencies": {\n    "typescript": "npm:@typescript/typescript6@^6.0.2"\n  }\n}'))
      .toEqual({ typescript: 3, '@typescript/typescript6': 3 });
  });

  it('package.json: escaped quotes and braces inside strings do not shift lines', () => {
    const text = '{\n  "description": "a { \\"quoted\\" } brace",\n  "dependencies": {\n    "a": "1",\n    "b": "2"\n  }\n}\n';
    expect(lines('package.json', text)).toEqual({ a: 4, b: 5 });
  });

  it('composer.json: require then require-dev; deno.json imports', () => {
    expect(lines('composer.json', '{\n "require": {\n  "php": ">=8",\n  "guzzlehttp/guzzle": "^7"\n },\n "require-dev": {\n  "phpunit/phpunit": "^10"\n }\n}'))
      .toEqual({ php: 3, 'guzzlehttp/guzzle': 4, 'phpunit/phpunit': 7 });
    expect(lines('deno.json', '{\n  "imports": {\n    "preact": "npm:preact@^10.19.0",\n    "std/": "jsr:@std/x"\n  }\n}')).toEqual({ preact: 3 });
  });

  it('requirements.txt: comments, options, continuations, extras and markers', () => {
    const text = ['# pinned', '-r base.txt', '--hash=sha256:abc', 'Django[bcrypt]==4.2.1 ; python_version > "3"', 'requests>=2 \\', '    --hash=sha256:1',
      'flask  # web', '-e git+https://x/y.git#egg=z', 'pkg @ https://example.com/pkg.whl'].join('\n');
    expect(lines('requirements-dev.txt', text)).toEqual({ Django: 4, requests: 5, flask: 7, pkg: 9 });
    // Compiled requirements in a requirements/ directory (golden superset: requirements/base.txt with "# via" lines).
    expect(lines('requirements/base.txt', '-e ./core\n    # via app\nalembic==1.15.2\n    # via flask-migrate\n')).toEqual({ alembic: 3 });
  });

  it('pyproject.toml: PEP 621 arrays (one line and multi-line), optional deps, groups, Poetry tables', () => {
    const text = [
      '[project]', 'name = "x"', 'dependencies = ["httpx>=0.27", "pydantic"]', '[project.optional-dependencies]', 'dev = [', '  "pytest>=8",', '  "ruff",', ']',
      '[dependency-groups]', 'lint = ["mypy"]', '[tool.poetry.dependencies]', 'python = "^3.11"', 'fastapi = "^0.110"', '[tool.poetry.group.test.dependencies]', 'coverage = "*"',
      '[tool.uv]', 'dev-dependencies = ["black"]',
    ].join('\n');
    expect(lines('backend/pyproject.toml', text)).toEqual({ httpx: 3, pydantic: 3, pytest: 6, ruff: 7, mypy: 10, python: 12, fastapi: 13, coverage: 15, black: 17 });
  });

  it('Pipfile and Cargo.toml (sub-tables, target tables, renames, workspace)', () => {
    expect(lines('Pipfile', '[[source]]\nurl = "x"\n[packages]\nrequests = "*"\n[dev-packages]\npytest = "*"\n')).toEqual({ requests: 4, pytest: 6 });
    const cargo = [
      '[package]', 'name = "app"', '[dependencies]', 'serde = { version = "1", features = ["derive"] }', 'tokio = "1"', 'rand08 = { package = "rand", version = "0.8" }',
      '[dependencies.regex]', 'version = "1"', '[target.\'cfg(unix)\'.dependencies]', 'libc = "0.2"', '[dev-dependencies]', 'proptest = "1"',
      '[workspace.dependencies]', 'anyhow = "1"',
    ].join('\n');
    expect(lines('Cargo.toml', cargo)).toEqual({ serde: 4, tokio: 5, rand08: 6, rand: 6, regex: 7, libc: 10, proptest: 12, anyhow: 14 });
  });

  it('go.mod: single requires and require blocks; replace ignored', () => {
    const text = 'module x\n\ngo 1.22\n\nrequire github.com/a/b v1.0.0\n\nrequire (\n\tgolang.org/x/net v0.20.0 // indirect\n\tgithub.com/c/d v2.0.0+incompatible\n)\nreplace github.com/a/b => ../b\n';
    expect(lines('go.mod', text)).toEqual({ 'github.com/a/b': 5, 'golang.org/x/net': 8, 'github.com/c/d': 9 });
    // A replacement module is declared on its replace line (golden grafana: dolthub/go-mysql-server => grafana fork).
    const fork = 'require github.com/dolthub/gms v0.19.1\nreplace (\n\tgithub.com/x/y => ../y\n\tgithub.com/dolthub/gms => github.com/grafana/gms v0.20.2-grafana-4\n)\nreplace cuelang.org/go => github.com/grafana/cue v0.0.0-2023\n';
    expect(lines('go.mod', fork)).toEqual({ 'github.com/dolthub/gms': 1, 'github.com/grafana/gms': 4, 'github.com/grafana/cue': 6 });
  });

  it('Gemfile and mix.exs', () => {
    expect(lines('Gemfile', 'source "https://rubygems.org"\ngem "rails", "~> 7.1"\ngroup :test do\n  gem \'rspec\'\nend\n')).toEqual({ rails: 2, rspec: 4 });
    expect(lines('mix.exs', 'defp deps do\n  [\n    {:phoenix, "~> 1.7"},\n    # {:old, "1"},\n    {:jason, ">= 0.0.0"}, {:plug, "1.0"}\n  ]\nend')).toEqual({ phoenix: 3, jason: 5, plug: 5 });
  });

  it('pom.xml: version line, ${property} -> its <properties> line, dependencyManagement after dependencies', () => {
    const pom = [
      '<project>', '  <properties>', '    <jackson.version>2.15.0</jackson.version>', '  </properties>', '  <dependencyManagement><dependencies>', '    <dependency>',
      '      <groupId>org.yaml</groupId>', '      <artifactId>snakeyaml</artifactId>', '      <version>1.33</version>', '    </dependency>', '  </dependencies></dependencyManagement>',
      '  <dependencies>', '    <dependency>', '      <groupId>com.fasterxml.jackson.core</groupId>', '      <artifactId>jackson-databind</artifactId>', '      <version>${jackson.version}</version>',
      '    </dependency>', '    <dependency>', '      <groupId>org.slf4j</groupId>', '      <artifactId>slf4j-api</artifactId>', '    </dependency>',
      '    <dependency>', '      <groupId>org.yaml</groupId>', '      <artifactId>snakeyaml</artifactId>', '    </dependency>', '  </dependencies>', '</project>',
    ].join('\n');
    // snakeyaml is used without a version: its line is the managed <version> (9); slf4j has neither: its <artifactId>.
    expect(lines('pom.xml', pom)).toEqual({ 'com.fasterxml.jackson.core:jackson-databind': 3, 'org.slf4j:slf4j-api': 20, 'org.yaml:snakeyaml': 9 });
  });

  it('build.gradle(.kts) and libs.versions.toml (version.ref -> [versions] line)', () => {
    expect(lines('app/build.gradle.kts', 'dependencies {\n  implementation("com.squareup.okhttp3:okhttp:4.12.0")\n  // testImplementation("junit:junit:4.13")\n  api(group = "org.a", name = "b", version = "1")\n  implementation(libs.x)\n}'))
      .toEqual({ 'com.squareup.okhttp3:okhttp': 2, 'org.a:b': 4 });
    const catalog = '[versions]\nkotlin = "2.0.0"\nokhttp = "4.12.0"\n\n[libraries]\nokhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }\ncoil = { group = "io.coil-kt", name = "coil", version = "2.6.0" }\njunit = "junit:junit:4.13.2"\n';
    expect(lines('gradle/libs.versions.toml', catalog)).toEqual({ 'com.squareup.okhttp3:okhttp': 3, 'io.coil-kt:coil': 7, 'junit:junit': 8 });
  });

  it('.NET project files and packages.config', () => {
    expect(lines('src/App/App.csproj', '<Project>\n  <ItemGroup>\n    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />\n    <PackageReference\n      Include="Serilog" />\n  </ItemGroup>\n</Project>'))
      .toEqual({ 'Newtonsoft.Json': 3 });
    expect(lines('packages.config', '<packages>\n  <package id="jQuery" version="3.4.1" />\n</packages>')).toEqual({ jQuery: 2 });
  });

  it('lockfiles and unknown files are not manifests', () => {
    for (const p of ['package-lock.json', 'yarn.lock', 'poetry.lock', 'Cargo.lock', 'Gemfile.lock', 'go.sum', 'README.md']) expect(lineLocatorFor(p)).toBeUndefined();
  });

  it('malformed input never throws', () => {
    for (const p of ['package.json', 'pyproject.toml', 'pom.xml', 'Cargo.toml', 'composer.json']) {
      for (const t of ['', '{', '{"dependencies": {"a": ', '[[[', '<dependency><artifactId>x', '"\\']) expect(() => declarationLines(p, t)).not.toThrow();
    }
  });
});
