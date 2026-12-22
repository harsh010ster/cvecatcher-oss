/** Cdxgen JS quirks in cycloneDxToAssets (dogfood denoland/fresh, mastodon). */
import { describe, expect, it } from 'vitest';
import { assetId } from '@cvecatcher/contracts';
import { T } from '@cvecatcher/contracts/fakes';
import { componentUsageScope, cycloneDxToAssets, normalizeJsPurl, usageScopeOf, type CdxBom, type CdxComponent } from '../src/cyclonedx.js';
import { parsePurl } from '../src/purl.js';

const OPTS = { tenantId: T, targetId: 'tgt-fresh', basePath: '/work/fresh' };
const denoProps = (source: string, extra: { name: string; value: string }[] = []) =>
  [{ name: 'SrcFile', value: '/work/fresh/deno.lock' }, { name: 'cdx:deno:source', value: source }, ...extra];

function bom(components: CdxComponent[]): CdxBom {
  return {
    bomFormat: 'CycloneDX', specVersion: '1.6', metadata: { component: { 'bom-ref': 'root', name: 'fresh' } }, components,
    dependencies: [{ ref: 'root', dependsOn: components.map((c) => c['bom-ref']!).filter(Boolean) }],
  };
}

describe('Deno peer-suffixed npm versions (dogfood deno-fresh bug 1: 218 of 808 npm components unmatched)', () => {
  const vite: CdxComponent = {
    'bom-ref': 'vite', type: 'library', name: 'vite', version: '7.3.1_@types+node@24.9.2_picomatch@4.0.3',
    purl: 'pkg:npm/vite@7.3.1_%40types%2Bnode%4024.9.2_picomatch%404.0.3', properties: denoProps('npm'),
  };

  it('cuts the version at the first "_" and rebuilds the purl before the asset id is computed', () => {
    const [a] = cycloneDxToAssets(bom([vite]), OPTS);
    expect(a).toMatchObject({ name: 'vite', version: '7.3.1', purl: 'pkg:npm/vite@7.3.1', ecosystem: 'npm', location: { manifestPath: 'deno.lock' } });
    // The same id a fixed cdxgen (clean version) would give: ids stay stable across the upstream fix.
    expect(a!.id).toBe(assetId(T, 'tgt-fresh', 'deno.lock', 'pkg:npm/vite@7.3.1'));
    expect(a!.versionStatus).toBeUndefined();
  });

  it('keeps scoped names, qualifiers and subpaths; leaves clean and non-npm versions alone', () => {
    const p = 'pkg:npm/%40babel/plugin-transform-modules-systemjs@7.29.0_%40babel%2Bcore%407.28.5?foo=bar#lib';
    expect(normalizeJsPurl({}, p, parsePurl(p)!).purl).toBe('pkg:npm/%40babel/plugin-transform-modules-systemjs@7.29.0?foo=bar#lib');
    for (const clean of ['pkg:npm/lodash@4.17.21', 'pkg:pypi/my_pkg@1.0_1', 'pkg:npm/odd@latest_x']) {
      expect(normalizeJsPurl({}, clean, parsePurl(clean)!).purl).toBe(clean);
    }
  });
});

describe('JSR packages are not npm (dogfood deno-fresh bug 2: 48 JSR packages counted as checked npm)', () => {
  it('rewrites cdxgen\'s @jsr/<scope>__<name> to pkg:jsr from cdx:deno:jsrKey, with no ecosystem (a coverage gap)', () => {
    const http: CdxComponent = {
      'bom-ref': 'jsr-http', type: 'library', name: 'std__http', group: '@jsr', version: '1.0.25',
      purl: 'pkg:npm/%40jsr/std__http@1.0.25', properties: denoProps('jsr', [{ name: 'cdx:deno:jsrKey', value: '@std/http@1.0.25' }]),
    };
    const [a] = cycloneDxToAssets(bom([http]), OPTS);
    expect(a).toMatchObject({ name: '@std/http', version: '1.0.25', purl: 'pkg:jsr/%40std/http@1.0.25' });
    expect(a!.ecosystem).toBeUndefined();
    expect(a!.id).toBe(assetId(T, 'tgt-fresh', 'deno.lock', 'pkg:jsr/%40std/http@1.0.25'));
  });

  it('without the jsrKey property, the name is derived from the @jsr npm-compat name (only for deno.lock components)', () => {
    const c: CdxComponent = { purl: 'pkg:npm/%40jsr/fresh__core@2.1.0', properties: [{ name: 'SrcFile', value: 'deno.lock' }] };
    expect(normalizeJsPurl(c, c.purl!, parsePurl(c.purl!)!).purl).toBe('pkg:jsr/%40fresh/core@2.1.0');
    // The npm registry's own @jsr scope in a package-lock stays npm.
    const npmScope: CdxComponent = { purl: 'pkg:npm/%40jsr/std__http@1.0.25', properties: [{ name: 'SrcFile', value: 'package-lock.json' }] };
    expect(normalizeJsPurl(npmScope, npmScope.purl!, parsePurl(npmScope.purl!)!).purl).toBe(npmScope.purl);
  });
});

describe('cdxgen scope "excluded" is not development (dogfood deno-fresh: root import rollup scored as dev-only)', () => {
  it('cycloneDxToAssets ignores CycloneDX scope; package-manager flags still count', () => {
    const rollup: CdxComponent = { 'bom-ref': 'rollup', name: 'rollup', version: '4.55.1', scope: 'excluded', purl: 'pkg:npm/rollup@4.55.1', properties: denoProps('npm') };
    const tsx: CdxComponent = {
      'bom-ref': 'tsx', name: 'tsx', version: '3.12.6', scope: 'excluded', purl: 'pkg:npm/tsx@3.12.6',
      properties: [{ name: 'SrcFile', value: 'package-lock.json' }, { name: 'cdx:npm:package:development', value: 'true' }],
    };
    const assets = cycloneDxToAssets(bom([rollup, tsx]), OPTS);
    expect(assets.find((a) => a.name === 'rollup')!.location.scope).toBeUndefined();
    expect(assets.find((a) => a.name === 'tsx')!.location.scope).toBe('development');
  });

  it('componentUsageScope; the deprecated usageScopeOf keeps its old answer for existing callers', () => {
    expect(componentUsageScope({ scope: 'excluded' })).toBeUndefined();
    expect(componentUsageScope({ scope: 'optional', properties: [{ name: 'cdx:npm:package:optional', value: 'true' }] })).toBe('optional');
    expect(usageScopeOf({ scope: 'excluded' })).toBe('development');
  });

  it('is deterministic', () => {
    const c: CdxComponent = { 'bom-ref': 'v', name: 'vite', version: '7.3.1_x@1.0.0', purl: 'pkg:npm/vite@7.3.1_x%401.0.0', properties: denoProps('npm') };
    expect(JSON.stringify(cycloneDxToAssets(bom([c]), OPTS))).toBe(JSON.stringify(cycloneDxToAssets(bom([c]), OPTS)));
  });
});
