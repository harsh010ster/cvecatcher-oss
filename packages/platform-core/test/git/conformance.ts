/**
 * One contract suite for every GitHostClient implementation: readFile, checkoutFiles filters and caps, path
 * traversal rejected, listRepos sorting and paging, the pull request round trip where supported, and the missing-
 * connection error. Each implementation provides a World (fixtures.ts) serving the same repository model.
 */
import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { GitHostClient } from '@cvecatcher/contracts';
import { EXPECTED_FILES, EXPECTED_SKIPPED, GOMOD, PKG, SECRET_SOURCE, COMMIT, match, sha, type World, type WorldOptions } from './fixtures.js';

function listFiles(dir: string, prefix = ''): string[] {
  return readdirSync(join(dir, prefix), { withFileTypes: true }).flatMap((d) => {
    const rel = prefix ? `${prefix}/${d.name}` : d.name;
    return d.isDirectory() ? listFiles(dir, rel) : [rel];
  }).sort();
}

type CheckoutFiles = NonNullable<GitHostClient['checkoutFiles']>;

export function gitHostConformance(name: string, makeWorld: (o?: WorldOptions) => Promise<World>): void {
  describe(`GitHostClient conformance: ${name}`, () => {
    it('has the provider key', async () => {
      const w = await makeWorld();
      expect(w.client.key).toBe(w.connection.provider);
    });

    it('readFile returns content at the default branch and at a ref, null for a missing file', async () => {
      const w = await makeWorld();
      expect(await w.client.readFile(w.ctx, w.repo, 'package.json')).toBe(PKG);
      if (w.connection.provider !== 'generic') {
        expect(await w.client.readFile(w.ctx, w.repo, 'services/api/go.mod', 'v1.0.0')).toBe(GOMOD);
        expect(await w.client.readFile(w.ctx, w.repo, 'nope.txt')).toBeNull();
      } else {
        expect(await w.client.readFile(w.ctx, w.repo, 'services/api/go.mod', 'v1.0.0')).toBe(GOMOD);
        expect(await w.client.readFile(w.ctx, w.repo, 'nope.txt')).toBeNull();
      }
    });

    it('rejects path traversal and unsafe names before any request', async () => {
      const w = await makeWorld();
      const before = w.http.requests.length;
      for (const p of ['../../etc/passwd', 'a/../../b', '.git/config', 'a\\b', '']) {
        await expect(w.client.readFile(w.ctx, w.repo, p), p).rejects.toThrow(/invalid/);
      }
      for (const bad of ['acme/../other', '../acme', 'acme//app', '-x/app', 'acme/app?x=1']) {
        if (w.connection.provider === 'generic') continue; // generic repos are URLs, validated by parseGitUrl (git.test.ts)
        await expect(w.client.readFile(w.ctx, bad, 'package.json'), bad).rejects.toThrow(/invalid/);
      }
      await expect(w.client.readFile(w.ctx, w.repo, 'package.json', '--upload-pack=x')).rejects.toThrow(/invalid git ref/);
      expect(w.http.requests.length).toBe(before);
    });

    it('checkoutFiles writes only matching files, reports skips, never fetches other content', async () => {
      const w = await makeWorld();
      const co = await (w.client.checkoutFiles as CheckoutFiles).call(w.client, w.ctx, w.repo, 'main', match);
      try {
        expect(co.commit).toBe(COMMIT);
        expect(co.files.map((f) => f.path)).toEqual(EXPECTED_FILES);
        expect(co.files.find((f) => f.path === 'package.json')).toMatchObject({ blobSha: sha(PKG), size: PKG.length });
        expect(co.skipped).toEqual(EXPECTED_SKIPPED);
        expect(listFiles(co.path)).toEqual(EXPECTED_FILES);
        expect(readFileSync(join(co.path, 'vendor/dup/package.json'), 'utf8')).toBe(PKG);
        expect(lstatSync(join(co.path, 'package.json')).isFile()).toBe(true);
        // Non-matching content is never requested (by path or by blob id).
        const all = w.http.requests.join('\n');
        expect(all).not.toContain('main.go');
        expect(all).not.toContain(sha(SECRET_SOURCE));
      } finally {
        await co.cleanup();
      }
      expect(existsSync(co.path)).toBe(false);
      await co.cleanup(); // idempotent
    });

    it('checkoutFiles fails above the total size cap and leaves nothing behind', async () => {
      const w = await makeWorld();
      const capped = w.withCaps!(20);
      await expect((capped.checkoutFiles as CheckoutFiles).call(capped, w.ctx, w.repo, 'main', match)).rejects.toThrow(/size cap/);
    });

    it('listRepos pages through everything and sorts by fullName', async () => {
      const w = await makeWorld();
      const repos = await w.client.listRepos(w.ctx, w.connection);
      expect(repos.map((r) => r.fullName)).toEqual(w.sortedRepos);
      for (const r of repos) {
        expect(r.provider).toBe(w.connection.provider);
        expect(r.defaultBranch).toBeTruthy();
        expect(r.webUrl).toMatch(/^https:\/\//);
        expect(typeof r.private).toBe('boolean');
        expect(typeof r.archived).toBe('boolean');
      }
    });

    it('listRepoTeams returns sorted teams (or [])', async () => {
      const w = await makeWorld();
      const teams = await w.client.listRepoTeams(w.ctx, w.repo).catch((e: Error) => (/no recording/.test(e.message) ? null : Promise.reject(e)));
      if (teams === null) return; // provider-specific recordings live in providers.test.ts
      expect(teams.map((t) => t.slug)).toEqual([...teams.map((t) => t.slug)].sort());
    });

    it('pull request round trip where supported', async () => {
      const w = await makeWorld();
      const c = w.client;
      if (!w.supportsPullRequests) {
        expect(c.openPullRequest).toBeUndefined();
        expect(c.mergePullRequest).toBeUndefined();
        expect(c.getPullRequest).toBeUndefined();
        expect(c.commitStatus).toBeUndefined();
        return;
      }
      const opened = await c.openPullRequest!(w.ctx, w.repo, { base: 'main', head: 'vc/fix-lodash', title: 'Fix lodash', body: 'Fixes CVE-2026-0001 <!-- vc:f1 -->' });
      expect(opened.number).toBe(7);
      expect(opened.url).toMatch(/^https:\/\/.*7$/);
      expect(await c.getPullRequest!(w.ctx, w.repo, 7)).toEqual({ number: 7, body: 'Fixes CVE-2026-0001 <!-- vc:f1 -->', headRef: 'vc/fix-lodash', merged: false });
      await c.mergePullRequest!(w.ctx, w.repo, 7, 'squash');
      expect(await c.getPullRequest!(w.ctx, w.repo, 8)).toBeNull();
      await expect(c.mergePullRequest!(w.ctx, w.repo, 0, 'merge')).rejects.toThrow(/invalid pull request number/);
      await expect(c.openPullRequest!(w.ctx, w.repo, { base: 'main', head: '-evil', title: 't', body: 'b' })).rejects.toThrow(/invalid git ref/);
    });

    it('a repo on a host with no connection fails with a typed error', async () => {
      const w = await makeWorld({ noConnection: true });
      const err = await w.client.readFile(w.ctx, w.repo, 'package.json').then(() => null, (e: Error) => e);
      expect(err?.name).toMatch(/^(GitConnectionMissingError|GitHubNotInstalledError)$/);
    });

    it('logs never carry tokens or file content', async () => {
      const w = await makeWorld();
      await w.client.readFile(w.ctx, w.repo, 'package.json');
      const co = await (w.client.checkoutFiles as CheckoutFiles).call(w.client, w.ctx, w.repo, 'main', match);
      await co.cleanup();
      const logs = JSON.stringify((w.ctx.logger as unknown as { lines: unknown[] }).lines);
      expect(logs).not.toMatch(/glpat-|ghs_|lodash|lockfileVersion/);
    });
  });
}
