/** Regression guards for the WP-67 out-of-scope findings fixed by the integrator (2026-11-29). */
import { describe, expect, it } from 'vitest';
import { ManifestParseError, parseNpmLockfile } from '../../src/npm/index.js';
import { MAX_YAML_DEPTH, yamlNestingDepth } from '../../src/npm/yaml-guard.js';
import { gradleCatalogIndex } from '../../src/maven/adapter.js';
import { dockerfileInstructions } from '../../src/oci/dockerfile.js';
import { parsePubspecLock } from '../../src/pub/index.js';

const named = (fn: () => unknown) => {
  try { fn(); } catch (e) { return (e as Error).name; }
  return 'returned';
};

describe('WP-67 findings, fixed', () => {
  it('a pnpm-lock.yaml of 10^5 "[" is rejected before the YAML parser can abort the process', () => {
    const t = Date.now();
    expect(() => parseNpmLockfile('pnpm-lock.yaml', '['.repeat(100_000))).toThrow(ManifestParseError);
    expect(() => parseNpmLockfile('pnpm-lock.yaml', '['.repeat(100_000))).toThrow(/nested deeper than 200 levels/);
    expect(Date.now() - t).toBeLessThan(1_000);
  });

  it('a pnpm-lock.yaml nested 3000 indentation levels deep is a named, deterministic error', () => {
    const deep = Array.from({ length: 3_000 }, (_, i) => `${' '.repeat(2 * i)}k${i}:`).join('\n');
    const msg = () => { try { parseNpmLockfile('pnpm-lock.yaml', deep); } catch (e) { return `${(e as Error).name}: ${(e as Error).message}`; } return ''; };
    expect(msg()).toMatch(/^ManifestParseError: /);
    expect(msg()).toBe(msg());
  });

  it('pubspec.lock nesting is rejected with the same text every run', () => {
    const lock = `packages:\n  a: ${'['.repeat(100_000)}\n`;
    const msg = () => { try { parsePubspecLock('pubspec.lock', lock); } catch (e) { return (e as Error).message; } return ''; };
    expect(msg()).toMatch(/nested deeper than/);
    expect(msg()).toBe(msg());
  });

  it('depth is measured outside quotes and comments; real lockfiles are far below the limit', () => {
    expect(yamlNestingDepth('a: "[[[[[["\nb: \'{{{{\'\n# [[[[[[[\nc: [1, [2, {d: 3}]]\n')).toBe(3);
    expect(yamlNestingDepth('importers:\n  .:\n    dependencies:\n      a:\n        specifier: ^1\n')).toBe(4);
    expect(MAX_YAML_DEPTH).toBeGreaterThanOrEqual(100);
  });

  it('an invalid Gradle version catalog throws a named ManifestParseError', () => {
    expect(named(() => gradleCatalogIndex('gradle/libs.versions.toml', '[libraries]\na = "g:a:1"\na = "g:a:2"\n'))).toBe('ManifestParseError');
  });

  it('a Dockerfile line with a 10^5-space run is read in linear time', () => {
    const t = Date.now();
    dockerfileInstructions(`FROM alpine:3.19\nRUN echo${' '.repeat(100_000)}x\n`);
    expect(Date.now() - t).toBeLessThan(500);
  });
});
