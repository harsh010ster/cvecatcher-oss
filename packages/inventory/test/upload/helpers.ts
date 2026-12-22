import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import type { ManifestSource } from '../../src/reconcile.js';
import type { UploadedFile } from '../../src/upload/files.js';

export function uploadFixture(name: string): string {
  return readFileSync(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)), 'utf8');
}

export const SHA = '0123456789abcdef0123456789abcdef01234567';

export const file = (path: string, content: string | Uint8Array): UploadedFile => ({
  path,
  content: typeof content === 'string' ? Buffer.from(content) : content,
});

export function packageLock(deps: Record<string, string>, direct: string[] = Object.keys(deps)): string {
  return JSON.stringify({
    name: 'app',
    lockfileVersion: 3,
    packages: {
      '': { name: 'app', dependencies: Object.fromEntries(direct.map((d) => [d, deps[d]])) },
      ...Object.fromEntries(Object.entries(deps).map(([n, v]) => [`node_modules/${n}`, { version: v }])),
    },
  });
}

/** Minimal npm lockfile reader standing in for the ecosystems adapter (inventory does not depend on ecosystems). */
export const NPM_LOCK_SOURCE: ManifestSource = {
  ecosystem: 'npm',
  matches: (p) => /(^|\/)package-lock\.json$/.test(p),
  parse(relPath, content): ManifestDeclaration[] {
    const doc = JSON.parse(content) as { packages: Record<string, { version?: string; dependencies?: Record<string, string> }> };
    const direct = new Set(Object.keys(doc.packages['']?.dependencies ?? {}));
    return Object.entries(doc.packages)
      .filter(([k]) => k.startsWith('node_modules/'))
      .map(([k, v]) => {
        const name = k.slice('node_modules/'.length);
        return { name, constraint: v.version!, resolved: v.version!, direct: direct.has(name), manifestPath: relPath };
      });
  },
  lockfile: { addMissing: true },
};
