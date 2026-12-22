import { describe, expect, it } from 'vitest';
import { isDevelopmentUnit, isSafeRelativePath, isToolInput, planResolutions, selectInputs, stripCredentialProperties, type DependencyFile } from '../src/index.js';

const f = (path: string, content = 'x') => ({ path, content });

describe('selectInputs (what may enter the sandbox)', () => {
  it('sends only the tool\'s dependency/build files under the unit root, sorted', () => {
    const files: DependencyFile[] = [
      f('svc/requirements.txt', 'flask\n'), f('svc/app.py', 'SECRET = 1'), f('svc/constraints.txt'), f('svc/setup.cfg'),
      f('other/requirements.txt'), f('svc/.env', 'TOKEN=x'), f('svc/pip.conf'), f('svc/node_modules/x/requirements.txt'),
    ];
    const sel = selectInputs({ tool: 'pip', root: 'svc', manifest: 'svc/requirements.txt' }, files);
    expect(sel).toEqual({ ok: true, files: [f('svc/constraints.txt'), f('svc/requirements.txt', 'flask\n'), f('svc/setup.cfg')] });
  });

  it('never sends credential files, whatever the tool', () => {
    for (const p of ['.netrc', 'settings.xml', '.mvn/settings.xml', 'local.properties', 'keys/release.jks', '.pypirc', 'a/.npmrc', 'gradle/x.pem'])
      for (const tool of ['pip', 'maven', 'gradle'] as const) expect(isToolInput(tool, p), `${tool} ${p}`).toBe(false);
  });

  it('Gradle gets scripts, catalogs, wrapper properties and convention-plugin sources, not app sources', () => {
    const ok = ['settings.gradle.kts', 'app/build.gradle', 'gradle/libs.versions.toml', 'gradle/wrapper/gradle-wrapper.properties', 'gradle.properties',
      'build-logic/convention/src/main/kotlin/AndroidApplicationConventionPlugin.kt', 'buildSrc/src/main/groovy/x.groovy', 'gradle/publish.gradle'];
    const no = ['app/src/main/kotlin/App.kt', 'app/src/main/AndroidManifest.xml', 'gradle/wrapper/gradle-wrapper.jar', 'gradlew', 'app/proguard-rules.pro'];
    for (const p of ok) expect(isToolInput('gradle', p), p).toBe(true);
    for (const p of no) expect(isToolInput('gradle', p), p).toBe(false);
  });

  it('strips credential keys from gradle.properties', () => {
    const out = stripCredentialProperties('org.gradle.jvmargs=-Xmx2g\nmavenPassword=hunter2\nsigning.keyId=ABC\nsystemProp.gradle.wrapperPassword: x\nGITHUB_TOKEN=ghp_x\nkotlin.code.style=official\n# token comment stays\n');
    expect(out).toBe('org.gradle.jvmargs=-Xmx2g\nkotlin.code.style=official\n# token comment stays\n');
    const sel = selectInputs({ tool: 'gradle', root: '', manifest: 'settings.gradle' }, [f('settings.gradle'), f('gradle.properties', 'nexusPassword=p\nversion=1\n')]);
    expect(sel.ok && sel.files.find((x) => x.path === 'gradle.properties')?.content).toBe('version=1\n');
  });

  it('fails (never truncates) over the caps, and refuses unsafe paths', () => {
    const caps = { maxFileBytes: 10, maxTotalBytes: 15, maxFiles: 2 };
    const unit = { tool: 'maven' as const, root: '', manifest: 'pom.xml' };
    expect(selectInputs(unit, [f('pom.xml', 'x'.repeat(11))], caps)).toMatchObject({ ok: false });
    expect(selectInputs(unit, [f('pom.xml', 'x'.repeat(8)), f('a/pom.xml', 'x'.repeat(8))], caps)).toMatchObject({ ok: false });
    expect(selectInputs(unit, [f('pom.xml'), f('a/pom.xml'), f('b/pom.xml')], caps)).toMatchObject({ ok: false });
    expect(selectInputs(unit, [f('a/pom.xml')], caps)).toMatchObject({ ok: false, detail: 'pom.xml is not an allowed input' });
    for (const p of ['../pom.xml', '/etc/pom.xml', 'a/../pom.xml', 'a//pom.xml', 'a\\pom.xml', './pom.xml', '']) expect(isSafeRelativePath(p), p).toBe(false);
  });
});

describe('planResolutions (builds without a lockfile)', () => {
  it('plans unlocked Python, Maven and Gradle builds; skips locked ones and generated locks', () => {
    const files: DependencyFile[] = [
      f('requirements.txt', 'homeassistant>=2024\n-c homeassistant/package_constraints.txt\n'),
      f('requirements_test.txt', '-r requirements.txt\npytest\n'),
      f('homeassistant/package_constraints.txt', 'aiohttp==3.9.5\n'),
      f('locked/requirements.txt', 'certifi==2024.2.2 \\\n    --hash=sha256:abc\n'),
      f('compiled/requirements.in', 'flask\n'), f('compiled/requirements.txt', 'flask==3.0.0\n    # via -r requirements.in\n'),
      f('includes-only/requirements.txt', '-r ../requirements.txt\n'),
      f('poetry/pyproject.toml', '[tool.poetry.dependencies]\npython = "^3.11"\n'), f('poetry/poetry.lock', ''),
      f('lib/pyproject.toml', '[project]\nname = "lib"\ndependencies = ["httpx>=0.27"]\n'),
      f('tooling/pyproject.toml', '[tool.ruff]\nline-length = 100\n'),
      f('legacy/setup.py', 'from setuptools import setup'),
      f('java/pom.xml'), f('java/core/pom.xml'), f('java/web/pom.xml'),
      f('android/settings.gradle.kts'), f('android/app/build.gradle.kts'), f('android/build-logic/settings.gradle.kts'), f('android/build-logic/convention/build.gradle.kts'),
      f('locked-gradle/settings.gradle'), f('locked-gradle/app/build.gradle'), f('locked-gradle/app/gradle.lockfile'),
    ];
    const plan = planResolutions(files);
    expect(plan.units).toEqual([
      { tool: 'gradle', root: 'android', manifest: 'android/settings.gradle.kts' },
      { tool: 'maven', root: 'java', manifest: 'java/pom.xml' },
      { tool: 'pip', root: 'legacy', manifest: 'legacy/setup.py' },
      { tool: 'pip', root: 'lib', manifest: 'lib/pyproject.toml' },
      { tool: 'pip', root: '', manifest: 'requirements.txt' },
      { tool: 'pip', root: '', manifest: 'requirements_test.txt' },
    ]);
    expect(plan.skipped).toEqual([]);
  });

  it('caps the number of units, reporting the rest', () => {
    const files = Array.from({ length: 5 }, (_, i) => f(`s${i}/requirements.txt`, 'flask\n'));
    const plan = planResolutions(files, { maxUnits: 3 });
    expect(plan.units.map((u) => u.manifest)).toEqual(['s0/requirements.txt', 's1/requirements.txt', 's2/requirements.txt']);
    expect(plan.skipped.map((u) => u.manifest)).toEqual(['s3/requirements.txt', 's4/requirements.txt']);
  });

  it('a lone build.gradle is a build; buildSrc is not', () => {
    expect(planResolutions([f('build.gradle'), f('buildSrc/build.gradle.kts')]).units).toEqual([{ tool: 'gradle', root: '', manifest: 'build.gradle' }]);
  });

  it('marks development units by directory or requirements file name', () => {
    expect(isDevelopmentUnit({ tool: 'pip', root: '', manifest: 'requirements-dev.txt' })).toBe(true);
    expect(isDevelopmentUnit({ tool: 'pip', root: '', manifest: 'requirements_test.txt' })).toBe(true);
    expect(isDevelopmentUnit({ tool: 'pip', root: 'docs', manifest: 'docs/requirements.txt' })).toBe(true);
    expect(isDevelopmentUnit({ tool: 'pip', root: '', manifest: 'requirements.txt' })).toBe(false);
    expect(isDevelopmentUnit({ tool: 'pip', root: '', manifest: 'requirements_all.txt' })).toBe(false);
    expect(isDevelopmentUnit({ tool: 'maven', root: 'examples/demo', manifest: 'examples/demo/pom.xml' })).toBe(true);
  });
});
