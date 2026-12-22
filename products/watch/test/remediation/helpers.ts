import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Advisory, EcosystemAdapter, FixCandidate, HttpClient, Logger, PackageVersion, VersionScheme } from '@cvecatcher/contracts';
// Test-only: the real per-ecosystem schemes (Watch receives them injected in production; see WatchRemediationDeps).
import { MavenVersionScheme, NpmVersionScheme } from '../../../../packages/matching/src/index.js';
import { affectedBy, rangesFor } from '../../src/index.js';

export const npmScheme: VersionScheme = new NpmVersionScheme();
export const mavenScheme: VersionScheme = new MavenVersionScheme();

const fixture = (name: string) => fileURLToPath(new URL(`../fixtures/remediation/${name}`, import.meta.url));

type Packuments = Record<string, { versions: Record<string, { dependencies?: Record<string, string>; peerDependencies?: Record<string, string>; optionalDependencies?: Record<string, string>; deprecated?: string }> }>;

/** Recorded (trimmed) npm packuments: vitest, vite, vite-node, @vitest/mocker, tinypool (deps on each other only). */
export const packuments: Packuments = JSON.parse(readFileSync(fixture('npm-packuments.json'), 'utf8')) as Packuments;
/** Recorded OSV records (2026-11-28) for the D4 findings. */
export const osvAdvisories: Advisory[] = JSON.parse(readFileSync(fixture('osv-advisories.json'), 'utf8')) as Advisory[];
/** This repository's pnpm-lock.yaml as scanned in dogfood D4. */
export const cvecatcherLock: string = readFileSync(fixture('cvecatcher-pnpm-lock.yaml.txt'), 'utf8');

export const advisory = (id: string): Advisory => {
  const a = osvAdvisories.find((x) => x.id === id);
  if (!a) throw new Error(`no fixture advisory ${id}`);
  return a;
};

/** Serves the recorded packuments like registry.npmjs.org; counts requests. */
export class PackumentHttp implements HttpClient {
  readonly urls: string[] = [];
  constructor(private readonly docs: Packuments = packuments) {}
  async request(req: { url: string }): Promise<{ status: number; headers: Record<string, string>; body: Uint8Array }> {
    this.urls.push(req.url);
    const name = decodeURIComponent(req.url.replace(/^https:\/\/registry\.npmjs\.org\//, ''));
    const doc = this.docs[name];
    if (!doc) return { status: 404, headers: {}, body: new Uint8Array() };
    return { status: 200, headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode(JSON.stringify(doc)) };
  }
}

/** Minimal npm adapter over the recorded packuments (minimalSafeUpgrade with the real scheme). */
export function npmAdapter(docs: Packuments = packuments, scheme: VersionScheme = npmScheme): EcosystemAdapter {
  const listVersions = async (name: string): Promise<PackageVersion[]> =>
    Object.keys(docs[name]?.versions ?? {}).map((version) => ({ version }));
  return {
    key: 'npm',
    parseManifest: () => [],
    listVersions,
    releaseNotes: async () => '',
    async minimalSafeUpgrade(i): Promise<FixCandidate | null> {
      const affected = affectedBy(scheme, rangesFor(i.advisory, 'npm', i.packageName));
      const vs = (await listVersions(i.packageName)).map((v) => v.version).filter((v) => scheme.isValid(v) && !v.includes('-')).sort((a, b) => scheme.compare(a, b));
      const fixed = vs.filter((v) => scheme.compare(v, i.currentVersion) > 0 && !affected(v));
      const target = fixed[0];
      if (!target) return null;
      return { currentVersion: i.currentVersion, targetVersion: target, bump: scheme.bumpType(i.currentVersion, target), fixedVersions: fixed, remainingAdvisories: [], withinConstraint: true, foundAt: i.now };
    },
  };
}

export function memoryLogger(): Logger & { lines: { level: string; msg: string; fields?: Record<string, unknown> }[] } {
  const lines: { level: string; msg: string; fields?: Record<string, unknown> }[] = [];
  const mk = (bound: Record<string, unknown>): Logger => ({
    debug: (msg, fields) => void lines.push({ level: 'debug', msg, fields: { ...bound, ...fields } }),
    info: (msg, fields) => void lines.push({ level: 'info', msg, fields: { ...bound, ...fields } }),
    warn: (msg, fields) => void lines.push({ level: 'warn', msg, fields: { ...bound, ...fields } }),
    error: (msg, fields) => void lines.push({ level: 'error', msg, fields: { ...bound, ...fields } }),
    child: (f) => mk({ ...bound, ...f }),
  });
  return Object.assign(mk({}), { lines });
}

/**
 * Real npm packuments recorded for the PR #51 reproduction (fixtures/npm/record.mjs): vitest, vite,
 * @vitest/mocker, vite-node, tinypool with their full dependency / peer ranges (not only the ones between them).
 */
export const pr51Packuments: Packuments = (JSON.parse(readFileSync(fileURLToPath(new URL('./fixtures/npm/pr51-packuments.json', import.meta.url)), 'utf8')) as { packuments: Packuments }).packuments;

/** cvecatcherLock with `vite` declared by an importer (as a devDependency next to vitest), for the "declared" case. */
export function lockDeclaringVite(importer = '.'): string {
  const marker = importer === '.' ? '\n  .:\n    devDependencies:\n' : `\n  ${importer}:\n`;
  const at = cvecatcherLock.indexOf(marker);
  if (at < 0) throw new Error(`no importer ${importer} in the fixture lockfile`);
  const insertAt = importer === '.' ? at + marker.length : cvecatcherLock.indexOf('    devDependencies:\n', at) + '    devDependencies:\n'.length;
  const entry = "      vite:\n        specifier: ^5.4.0\n        version: 5.4.21(@types/node@22.20.7)(terser@5.51.4)\n";
  return cvecatcherLock.slice(0, insertAt) + entry + cvecatcherLock.slice(insertAt);
}
