import { describe, expect, it } from 'vitest';
import { introducedByChains, parseSandboxOutput, purlOf, type ResolutionUnit } from '../src/index.js';
import { lib, resultLine } from './helpers.js';

const pip: ResolutionUnit = { tool: 'pip', root: 'svc', manifest: 'svc/requirements.txt' };
const gradle: ResolutionUnit = { tool: 'gradle', root: '', manifest: 'settings.gradle' };
const ok = (bom: Record<string, unknown>, extra: Record<string, unknown> = {}) =>
  resultLine('N', { tool: 'pip', status: 'ok', toolVersion: 'uv 0.13.12', bom: { bomFormat: 'CycloneDX', specVersion: '1.6', ...bom }, ...extra });

const pipBom = {
  components: [
    lib('requests', 'requests', '2.32.3', [['cvc:direct', 'true'], ['cvc:manifest', 'svc/requirements.txt']]),
    lib('urllib3', 'urllib3', '2.2.1', [['cvc:manifest', 'svc/requirements.txt']]),
    lib('Charset_Normalizer', 'Charset_Normalizer', '3.3.2'),
  ],
  dependencies: [{ ref: 'requests', dependsOn: ['urllib3', 'Charset_Normalizer'] }],
};

describe('parseSandboxOutput (validation outside the sandbox)', () => {
  it('maps a CycloneDX result to sorted packages with purls rebuilt here and chains', () => {
    const r = parseSandboxOutput(`noise\n${ok(pipBom)}\nmore noise`, 'N', pip);
    expect(r).toEqual({
      ok: true,
      tool: 'uv 0.13.12',
      notes: [],
      packages: [
        { ecosystem: 'pypi', name: 'charset-normalizer', version: '3.3.2', purl: 'pkg:pypi/charset-normalizer@3.3.2', direct: false, scope: 'runtime', manifestPath: 'svc/requirements.txt', introducedBy: [['requests@2.32.3']] },
        { ecosystem: 'pypi', name: 'requests', version: '2.32.3', purl: 'pkg:pypi/requests@2.32.3', direct: true, scope: 'runtime', manifestPath: 'svc/requirements.txt' },
        { ecosystem: 'pypi', name: 'urllib3', version: '2.2.1', purl: 'pkg:pypi/urllib3@2.2.1', direct: false, scope: 'runtime', manifestPath: 'svc/requirements.txt', introducedBy: [['requests@2.32.3']] },
      ],
    });
  });

  it('is byte-identical for the same input (deterministic)', () => {
    expect(JSON.stringify(parseSandboxOutput(ok(pipBom), 'N', pip))).toBe(JSON.stringify(parseSandboxOutput(ok(pipBom), 'N', pip)));
  });

  it('requires exactly one result line with this run\'s nonce', () => {
    expect(parseSandboxOutput('nothing', 'N', pip)).toMatchObject({ ok: false, reason: 'invalid-output', detail: 'the sandbox printed no result' });
    expect(parseSandboxOutput(`${ok(pipBom)}\n${ok(pipBom)}`, 'N', pip)).toMatchObject({ ok: false, detail: 'the sandbox printed more than one result' });
    expect(parseSandboxOutput(ok(pipBom).replace(' N ', ' FORGED '), 'N', pip)).toMatchObject({ ok: false, detail: "the result does not carry this run's nonce" });
    expect(parseSandboxOutput('CVC-RESULT N {not json', 'N', pip)).toMatchObject({ ok: false, detail: 'the result is not JSON' });
  });

  it('passes through resolver errors with an allowed reason, sanitised', () => {
    const line = resultLine('N', { tool: 'pip', status: 'error', reason: 'network-blocked', detail: 'needs\u0007 a private index\n' + 'x'.repeat(400) });
    const r = parseSandboxOutput(line, 'N', pip);
    expect(r).toMatchObject({ ok: false, reason: 'network-blocked' });
    expect(!r.ok && r.detail.length).toBe(300);
    expect(!r.ok && /[\u0000-\u001f]/.test(r.detail)).toBe(false);
    expect(parseSandboxOutput(resultLine('N', { tool: 'pip', status: 'error', reason: 'timeout-lie' }), 'N', pip)).toMatchObject({ ok: false, reason: 'resolver-failed' });
  });

  it.each([
    ['another tool', resultLine('N', { tool: 'maven', status: 'ok' })],
    ['a missing toolVersion', ok(pipBom, { toolVersion: 'uv; rm -rf /' })],
    ['a non-CycloneDX bom', resultLine('N', { tool: 'pip', status: 'ok', toolVersion: 'uv 1.0', bom: { components: [] } })],
    ['an unexpected component field', ok({ components: [{ ...lib('a', 'a', '1'), description: 'x' }] })],
    ['a malformed name', ok({ components: [lib('a', 'a b', '1')] })],
    ['a malformed version', ok({ components: [lib('a', 'a', '1 && x')] })],
    ['a group on a PyPI component', ok({ components: [lib('a', 'a', '1', [], 'g')] })],
    ['a non-library component', ok({ components: [{ ...lib('a', 'a', '1'), type: 'application' }] })],
    ['a manifest outside the build', ok({ components: [lib('a', 'a', '1', [['cvc:manifest', 'other/requirements.txt']])] })],
    ['a traversal manifest', ok({ components: [lib('a', 'a', '1', [['cvc:manifest', 'svc/../../etc/passwd']])] })],
    ['an unknown property', ok({ components: [lib('a', 'a', '1', [['cvc:evil', 'x']])] })],
    ['a duplicate bom-ref', ok({ components: [lib('a', 'a', '1'), lib('a', 'b', '1')] })],
    ['an edge to an unknown component', ok({ components: [lib('a', 'a', '1')], dependencies: [{ ref: 'a', dependsOn: ['zzz'] }] })],
  ])('rejects the whole run for %s', (_, line) => {
    expect(parseSandboxOutput(line, 'N', pip)).toMatchObject({ ok: false, reason: 'invalid-output' });
  });

  it('enforces component and edge caps', () => {
    const many = { components: Array.from({ length: 11 }, (_, i) => lib(`p${i}`, `p${i}`, '1')) };
    expect(parseSandboxOutput(ok(many), 'N', pip, { maxComponents: 10, maxEdges: 5, maxNotes: 5 })).toMatchObject({ ok: false, detail: 'more than 10 components' });
    const edges = { components: [lib('a', 'a', '1'), lib('b', 'b', '1')], dependencies: [{ ref: 'a', dependsOn: Array(6).fill('b') }] };
    expect(parseSandboxOutput(ok(edges), 'N', pip, { maxComponents: 10, maxEdges: 5, maxNotes: 5 })).toMatchObject({ ok: false, detail: 'more than 5 dependency edges' });
  });

  it('Gradle: merges configurations, a package is development only when every configuration is a test one', () => {
    const doc = resultLine('N', {
      tool: 'gradle', status: 'ok', toolVersion: 'gradle 8.14.3', notes: [':app releaseRuntimeClasspath: 2 dependencies unresolved'],
      bom: { bomFormat: 'CycloneDX', specVersion: '1.6', components: [
        lib('g:a:1', 'a', '1', [['cvc:configuration', 'releaseRuntimeClasspath'], ['cvc:configuration', 'debugRuntimeClasspath'], ['cvc:direct', 'true'], ['cvc:manifest', 'app/build.gradle.kts']], 'g'),
        lib('junit:junit:4', 'junit', '4', [['cvc:configuration', 'testDebugUnitTestRuntimeClasspath']], 'junit'),
      ] },
    });
    const r = parseSandboxOutput(doc, 'N', gradle);
    expect(r).toMatchObject({ ok: true, notes: [':app releaseRuntimeClasspath: 2 dependencies unresolved'] });
    expect(r.ok && r.packages).toEqual([
      { ecosystem: 'maven', name: 'g:a', version: '1', purl: 'pkg:maven/g/a@1', direct: true, scope: 'runtime', manifestPath: 'app/build.gradle.kts', configurations: ['debugRuntimeClasspath', 'releaseRuntimeClasspath'] },
      { ecosystem: 'maven', name: 'junit:junit', version: '4', purl: 'pkg:maven/junit/junit@4', direct: false, scope: 'development', manifestPath: 'settings.gradle', configurations: ['testDebugUnitTestRuntimeClasspath'] },
    ]);
  });

  it('a development unit marks everything development', () => {
    const r = parseSandboxOutput(ok(pipBom), 'N', { tool: 'pip', root: 'svc', manifest: 'svc/requirements-dev.txt' });
    expect(r.ok && r.packages.every((p) => p.scope === 'development')).toBe(true);
  });
});

describe('purlOf / introducedByChains', () => {
  it('builds purls', () => {
    expect(purlOf('pypi', 'Zope.Interface', '6.0')).toBe('pkg:pypi/zope-interface@6.0');
    expect(purlOf('maven', 'org.slf4j:slf4j-api', '2.0.9')).toBe('pkg:maven/org.slf4j/slf4j-api@2.0.9');
    expect(purlOf('pypi', 'torch', '2.3.0+cpu')).toBe('pkg:pypi/torch@2.3.0+cpu');
  });

  it('keeps at most 5 shortest chains and survives cycles', () => {
    const pkg = (n: string, direct = false) => ({ pkg: { ecosystem: 'pypi' as const, name: n, version: '1', purl: n, direct, scope: 'runtime' as const, manifestPath: 'r' } });
    const nodes = new Map([...'abcdefg'].map((n) => [n, pkg(n, 'abcdef'.includes(n))]));
    nodes.set('x', pkg('x'));
    nodes.set('y', pkg('y'));
    const edges = new Map<string, Set<string>>([...'abcdef'].map((n) => [n, new Set(['x'])]));
    edges.set('x', new Set(['y']));
    edges.set('y', new Set(['x']));
    const chains = introducedByChains(nodes, edges);
    expect(chains.get('x')).toHaveLength(5);
    expect(chains.get('y')?.[0]).toEqual(['a@1', 'x@1']);
    expect(chains.has('a')).toBe(false);
  });
});
