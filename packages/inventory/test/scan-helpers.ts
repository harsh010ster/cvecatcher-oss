/** WP-128 test helpers: a tiny lockfile reader, an in-memory repository behind checkoutFiles, temp dirs. */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { FakeGitHubClient } from '@cvecatcher/contracts/fakes';
import { sha256Hex, type GitHubClient, type RepoFileEntry, type TenantContext } from '@cvecatcher/contracts';
import type { ManifestSource } from '../src/reconcile.js';
import { COMMIT } from './helpers.js';

const dirs: string[] = [];
export async function tempDir(): Promise<string> {
  const d = await mkdtemp(join(tmpdir(), 'vc-wp128-'));
  dirs.push(d);
  return d;
}
export async function cleanupTempDirs(): Promise<void> {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
}

/** A requirements-style lockfile reader: `name==version` per line, every package added (PyPI semantics). */
export const LOCK_SOURCE: ManifestSource = {
  ecosystem: 'pypi',
  matches: (p) => /(^|\/)requirements\.txt$/.test(p),
  parse: (rel, text) => text.split('\n').filter((l) => l.includes('==')).map((l) => {
    const [name, version] = l.trim().split('==') as [string, string];
    return { name, constraint: `==${version}`, resolved: version, direct: true, manifestPath: rel };
  }),
  lockfile: { addMissing: true, correctVersions: true },
};

export const lock = (prefix: string, n: number) => Array.from({ length: n }, (_, i) => `${prefix}-pkg-${i}==1.0.${i}`).join('\n');

/** checkoutFiles over an in-memory repository (writes the accepted files to a temp dir). */
export class FilesGitHub implements GitHubClient {
  private readonly fake = new FakeGitHubClient();
  readFile = this.fake.readFile.bind(this.fake);
  listRepoTeams = this.fake.listRepoTeams.bind(this.fake);
  mergePullRequest = this.fake.mergePullRequest.bind(this.fake);
  accepted: string[] = [];
  cleanups = 0;
  constructor(private readonly files: Record<string, string>, private readonly delayMs = 0) {}
  async checkout(): Promise<never> { throw new Error('full checkout not expected'); }
  async checkoutFiles(_c: TenantContext, _repo: string, _ref: string, match: (p: string) => boolean) {
    if (this.delayMs) await new Promise((r) => setTimeout(r, this.delayMs));
    const dir = await tempDir();
    this.accepted = Object.keys(this.files).sort().filter(match);
    const files: RepoFileEntry[] = [];
    for (const p of this.accepted) {
      await mkdir(dirname(join(dir, p)), { recursive: true });
      await writeFile(join(dir, p), this.files[p]!);
      files.push({ path: p, blobSha: sha256Hex(this.files[p]!).slice(0, 40) });
    }
    return { path: dir, commit: COMMIT, files, cleanup: async () => { this.cleanups++; } };
  }
}
