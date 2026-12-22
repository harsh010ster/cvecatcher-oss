/** Every reader entry point of every ecosystem adapter, as a fuzz target. */
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { createSchemeRegistry } from '../../../matching/src/schemes/registry.js';
import { ADAPTER_ECOSYSTEMS, createEcosystemAdapters } from '../../src/stack.js';
import type { Entry, FuzzTarget, ManifestFiles } from './harness.js';

/** Which reader each target exercises. */
export const READER_OWNER: Readonly<Record<string, string>> = {
  cargo: 'WP-67', composer: 'WP-67', rubygems: 'WP-67', hex: 'WP-67',
  pypi: 'WP-56', nuget: 'WP-57', maven: 'WP-58', npm: 'WP-59', go: 'WP-60',
  swift: 'WP-61', pub: 'WP-61', cran: 'WP-61', hackage: 'WP-61',
  oci: 'integrator',
};

export const OWNED = new Set(Object.entries(READER_OWNER).filter(([, o]) => o === 'WP-67').map(([e]) => e));

interface ReaderLike {
  parseManifest(path: string, content: string): unknown;
  parseLockfile?(path: string, content: string, files?: ManifestFiles): unknown;
  parseManifestWithFiles?(path: string, content: string, files?: ManifestFiles): unknown;
  coverageGaps?(path: string, content: string): unknown;
}

export function fuzzTargets(): FuzzTarget[] {
  const schemes = createSchemeRegistry({ genericFallback: true });
  const adapters = createEcosystemAdapters({ http: new RecordedHttpClient({}), scheme: (e) => schemes.get(e) });
  const out: FuzzTarget[] = [];
  for (const eco of ADAPTER_ECOSYSTEMS) {
    const a = adapters[eco] as unknown as ReaderLike;
    const owner = READER_OWNER[eco] ?? 'integrator';
    const add = (entry: Entry, run: FuzzTarget['run']) => out.push({ id: `${eco}.${entry}`, ecosystem: eco, entry, owner, run });
    add('parseManifest', (p, c) => a.parseManifest(p, c));
    if (a.parseLockfile) add('parseLockfile', (p, c, f) => a.parseLockfile!(p, c, f));
    if (a.parseManifestWithFiles) add('parseManifestWithFiles', (p, c, f) => a.parseManifestWithFiles!(p, c, f));
    // As reconcile calls it: right after the parse of the same file (NuGet hands out the gaps of that parse).
    if (a.coverageGaps) add('coverageGaps', (p, c, f) => {
      try { a.parseManifestWithFiles ? a.parseManifestWithFiles(p, c, f) : a.parseManifest(p, c); } catch { /* the parse targets cover parse errors */ }
      return a.coverageGaps!(p, c);
    });
  }
  return out;
}
