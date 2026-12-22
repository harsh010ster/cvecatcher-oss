import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { CommandRunner, HttpClient, RemediationRequest } from '@cvecatcher/contracts';
import { InMemorySecretStore, sampleAsset, sampleFinding, sampleFix, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { bumpCabalFreeze, LockfileEditRemediator } from '../../src/remediators/lockfile-edit.js';

const FREEZE = [
  'active-repositories: hackage.haskell.org:merge',
  'constraints: any.aeson ==2.1.2.1,',
  '             any.aeson +ordered-keymap,',
  '             any.text ==2.0.2,',
  '             any.text-short ==0.1.5,',
  '             any.zlib ==0.6.3.0',
  'index-state: hackage.haskell.org 2026-11-01T00:00:00Z',
  '',
].join('\n');

describe('bumpCabalFreeze (owner decision: our own Hackage lockfile bump)', () => {
  it('changes exactly the named pin, never a flag line or a package whose name only starts the same', () => {
    const r = bumpCabalFreeze(FREEZE, 'text', '2.1.1');
    expect(r.kind).toBe('edited');
    const out = (r as { content: string }).content;
    expect(out).toContain('any.text ==2.1.1,');
    expect(out).toContain('any.text-short ==0.1.5,');
    expect(out.split('\n').filter((l, i) => l !== FREEZE.split('\n')[i])).toEqual(['             any.text ==2.1.1,']);
    expect(bumpCabalFreeze(FREEZE, 'aeson', '2.2.3.0')).toMatchObject({ kind: 'edited' });
    expect((bumpCabalFreeze(FREEZE, 'aeson', '2.2.3.0') as { content: string }).content).toContain('any.aeson +ordered-keymap,');
    expect((bumpCabalFreeze(FREEZE, 'zlib', '0.7.1.0') as { content: string }).content).toContain('any.zlib ==0.7.1.0\n');
  });
  it('reports a pin already at the target, and a package that is not pinned', () => {
    expect(bumpCabalFreeze(FREEZE, 'text', '2.0.2')).toEqual({ kind: 'already', version: '2.0.2' });
    expect(bumpCabalFreeze(FREEZE, 'pandoc', '3.6')).toEqual({ kind: 'not-found' });
  });
});

const REPO = 'acme/hs-app';
const TOKEN = 'ghs_secret_token_value';

/** git: "clone" writes the repo's freeze file into the target dir; every other call succeeds. */
function fakeGit(files: Record<string, string>, fail?: string): CommandRunner & { calls: string[]; pushed: () => string } {
  let cloneDir = '';
  let atPush = '';
  const calls: string[] = [];
  return {
    calls,
    pushed: () => atPush,
    async run(cmd) {
      calls.push([cmd.bin, ...cmd.args].join(' '));
      if (fail && cmd.args[0] === fail) return { exitCode: 128, stdout: '', stderr: `fatal: could not read from https://x-access-token:${TOKEN}@github.com/${REPO}.git` };
      if (cmd.args[0] === 'push') atPush = await readFile(join(cloneDir, 'cabal.project.freeze'), 'utf8');
      if (cmd.args[0] === 'clone') {
        cloneDir = cmd.args.at(-1)!;
        for (const [p, c] of Object.entries(files)) {
          await mkdir(dirname(join(cloneDir, p)), { recursive: true });
          await writeFile(join(cloneDir, p), c);
        }
      }
      return { exitCode: 0, stdout: '', stderr: '' };
    },
  };
}

function api(status = 201): HttpClient & { posts: { url: string; body: unknown }[] } {
  const posts: { url: string; body: unknown }[] = [];
  return {
    posts,
    async request(req) {
      if (req.method === 'POST') {
        posts.push({ url: req.url, body: JSON.parse(String(req.body)) });
        return { status, headers: {}, body: new TextEncoder().encode(status === 201 ? JSON.stringify({ number: 7, html_url: `https://github.com/${REPO}/pull/7` }) : '{}') };
      }
      return { status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify([{ number: 5, html_url: `https://github.com/${REPO}/pull/5` }])) };
    },
  };
}

function request(path = 'cabal.project.freeze', to = '2.1.1'): RemediationRequest {
  const asset = sampleAsset('text', '2.0.2', 'hackage', { location: { targetId: 'tgt-hs', manifestPath: path, direct: true } });
  return {
    ctx: tenantContext(), finding: sampleFinding(asset), target: sampleTarget({ id: 'tgt-hs', ref: REPO, defaultBranch: 'main' }),
    fix: sampleFix({ currentVersion: '2.0.2', targetVersion: to, bump: 'minor', fixedVersions: [to] }), context: 'Security fix: HSEC-2026-0001',
  };
}

async function remediator(runner: CommandRunner, http: HttpClient) {
  const secrets = new InMemorySecretStore();
  await secrets.put(T, 'github.token', TOKEN);
  return new LockfileEditRemediator({ runner, http, secrets });
}

describe('LockfileEditRemediator', () => {
  it('supports Hackage freeze-file findings only (stack.yaml.lock pins carry hashes we cannot compute)', async () => {
    const r = await remediator(fakeGit({}), api());
    expect(r.supports(request())).toBe(true);
    expect(r.supports(request('stack.yaml.lock'))).toBe(false);
    expect(r.supports(request('pkg.cabal'))).toBe(false);
  });

  it('edits the pin, pushes a cvecatcher/ branch and opens the PR with the finding marker', async () => {
    const git = fakeGit({ 'cabal.project.freeze': FREEZE });
    const http = api();
    const out = await (await remediator(git, http)).propose(request());
    expect(out).toEqual({ kind: 'pr', provider: 'github', id: '7', url: `https://github.com/${REPO}/pull/7`, branch: 'cvecatcher/text-2.1.1', aiAuthored: false, remediator: 'lockfile-edit' });
    expect(git.pushed()).toContain('any.text ==2.1.1,');
    expect(git.calls.some((c) => c.startsWith('git push --force origin HEAD:refs/heads/cvecatcher/text-2.1.1'))).toBe(true);
    expect(http.posts[0]!.url).toBe(`https://api.github.com/repos/${REPO}/pulls`);
    expect(http.posts[0]!.body).toMatchObject({ head: 'cvecatcher/text-2.1.1', base: 'main', title: 'Update text to 2.1.1' });
    expect(JSON.stringify(http.posts[0]!.body)).toContain('cvecatcher:finding=');
  });

  it('reuses the open PR when the branch already has one (HTTP 422), and is a noop when the pin is already there', async () => {
    expect(await (await remediator(fakeGit({ 'cabal.project.freeze': FREEZE }), api(422))).propose(request())).toMatchObject({ kind: 'pr', id: '5' });
    expect(await (await remediator(fakeGit({ 'cabal.project.freeze': FREEZE }), api())).propose(request('cabal.project.freeze', '2.0.2'))).toEqual({ kind: 'noop', reason: 'cabal.project.freeze already pins text 2.0.2' });
  });

  it('never leaks the token in an error', async () => {
    const err = await (await remediator(fakeGit({}, 'clone'), api())).propose(request()).catch((e: Error) => e);
    expect(String((err as Error).message)).toContain('[REDACTED]');
    expect(String((err as Error).message)).not.toContain(TOKEN);
  });
});
