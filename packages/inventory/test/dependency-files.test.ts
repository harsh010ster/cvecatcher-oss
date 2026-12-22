import { describe, expect, it } from 'vitest';
import { isDependencyFile } from '../src/dependency-files.js';

describe('isDependencyFile (contracts v0.6)', () => {
  it('accepts manifests, lockfiles, build files and census-listed files', () => {
    for (const p of [
      'package.json', 'web/yarn.lock', 'pnpm-lock.yaml', 'apps/a/bun.lock', 'Cargo.lock', 'crates/x/Cargo.toml', 'Gemfile.lock', 'composer.lock',
      'mix.lock', 'go.mod', 'go.sum', 'vendor/modules.txt', 'pom.xml', 'build.gradle.kts', 'gradle/libs.versions.toml', 'build.sbt', 'project/plugins.sbt',
      'deps.edn', 'src/App/App.csproj', 'Directory.Packages.props', 'requirements-dev.txt', 'requirements/base.in', 'pyproject.toml', 'uv.lock',
      'Package.resolved', 'pubspec.lock', 'renv.lock', 'pandoc.cabal', 'cabal.project.freeze', 'Podfile.lock', 'Dockerfile', 'conanfile.txt',
    ]) expect(isDependencyFile(p), p).toBe(true);
  });

  it('rejects source code and skipped trees', () => {
    for (const p of ['src/index.ts', 'README.md', 'lib/a.go', 'main.py', 'node_modules/x/package.json', '.git/config', 'vendor/github.com/x/go.mod', 'docs/img.png', ''])
      expect(isDependencyFile(p), p).toBe(false);
  });
});
