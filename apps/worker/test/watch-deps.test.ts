import { describe, expect, it } from 'vitest';
import { FactoryRegistry, type HttpClient } from '@cvecatcher/contracts';
import { toWatchDeps, type ProductDeps } from '../src/products.js';

// 2026-11-28: the worker passed ProductDeps to Watch unchanged, so WP-40 parent bumps and declared-constraint reading
// were never on in production. This pins the wiring.
describe('worker -> Watch deps', () => {
  it('passes manifest access and remediation planning (npm and Maven parent metadata, WP-40 / WP-65)', () => {
    const http: HttpClient = { request: async () => ({ status: 404, headers: {}, body: new Uint8Array() }) };
    const noMaven = { targets: {}, github: {}, sboms: {}, schemes: new FactoryRegistry('VersionScheme'), ecosystems: new FactoryRegistry('EcosystemAdapter'), http } as unknown as ProductDeps;
    const w = toWatchDeps(noMaven);
    expect(w.manifests).toEqual({ targets: noMaven.targets, github: noMaven.github, sboms: noMaven.sboms });
    expect(w.remediation?.schemes).toBe(noMaven.schemes);
    expect(typeof w.remediation?.metadata?.('npm')?.versions).toBe('function');
    // Maven metadata needs the Maven adapter (published versions); none without it, and none for other ecosystems.
    expect(w.remediation?.metadata?.('maven')).toBeUndefined();
    expect(w.remediation?.metadata?.('pypi')).toBeUndefined();
    const ecosystems = new FactoryRegistry<string, { key: string; listVersions(): Promise<[]> }>('EcosystemAdapter').register({ key: 'maven', listVersions: async () => [] });
    const m = toWatchDeps({ ...noMaven, ecosystems } as unknown as ProductDeps).remediation?.metadata?.('maven') as Record<string, unknown> | undefined;
    expect(['versions', 'resolveSubtree', 'projectGraph'].map((k) => typeof m?.[k])).toEqual(['function', 'function', 'function']);
  });
});
