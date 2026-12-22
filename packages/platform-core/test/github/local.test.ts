import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import { LocalCheckoutGitHubClient, parseLocalRepos } from '../../src/github/index.js';

describe('LocalCheckoutGitHubClient', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vc-local-'));
  mkdirSync(join(dir, '.github'));
  writeFileSync(join(dir, '.github', 'CODEOWNERS'), '* @acme/platform\n');
  const gh = new LocalCheckoutGitHubClient({ 'Acme/App': dir });
  const ctx = tenantContext('t-acme');

  it('reads files inside the checkout (repo names are case-insensitive)', async () => {
    expect(await gh.readFile(ctx, 'acme/app', '.github/CODEOWNERS')).toBe('* @acme/platform\n');
    expect(await gh.readFile(ctx, 'acme/app', 'missing.txt')).toBeNull();
  });
  it('never reads outside the checkout', async () => {
    expect(await gh.readFile(ctx, 'acme/app', '../../etc/passwd')).toBeNull();
  });
  it('checks out in place and rejects unknown repos and merges', async () => {
    expect((await gh.checkout(ctx, 'acme/app')).path).toBe(dir);
    await expect(gh.checkout(ctx, 'acme/other')).rejects.toThrow(/no local checkout/);
    await expect(gh.mergePullRequest()).rejects.toThrow(/not available/);
  });
  it('parses VC_DEV_LOCAL_REPOS', () => {
    expect(parseLocalRepos(' a/b=/x , bad , c/d=/y')).toEqual({ 'a/b': '/x', 'c/d': '/y' });
    expect(parseLocalRepos('')).toBeUndefined();
  });
});

describe('LocalCheckoutGitHubClient dependency files', async () => {
  const { execFileSync } = await import('node:child_process');
  const { existsSync, readdirSync, readFileSync, symlinkSync } = await import('node:fs');
  const { NodeCommandRunner, ScriptedCommandRunner } = await import('../../src/runtime/commands.js');
  const hasGit = (() => { try { execFileSync('git', ['--version']); return true; } catch { return false; } })();
  const match = (p: string) => /(^|\/)(package\.json|go\.mod)$/.test(p);

  it('without a command runner it offers no checkoutFiles (callers keep using checkout())', () => {
    const gh = new LocalCheckoutGitHubClient({ 'acme/app': '/nowhere' });
    expect(gh.checkoutFiles).toBeUndefined();
    expect(gh.changedPaths).toBeUndefined();
  });

  it.skipIf(!hasGit)('checks out only committed matching files at the ref, and lists changed paths', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'vc-localgit-'));
    const git = (...args: string[]) => execFileSync('git', ['-C', repo, '-c', 'user.email=t@example.invalid', '-c', 'user.name=t', ...args], { encoding: 'utf8' }).trim();
    git('init', '-q', '-b', 'main');
    mkdirSync(join(repo, 'svc'));
    writeFileSync(join(repo, 'package.json'), '{"name":"a"}\n');
    writeFileSync(join(repo, 'svc', 'go.mod'), 'module x\n');
    writeFileSync(join(repo, 'index.js'), 'console.log(1)\n');
    symlinkSync('../package.json', join(repo, 'svc', 'package.json'));
    git('add', '-A');
    git('commit', '-q', '-m', 'one');
    const first = git('rev-parse', 'HEAD');
    writeFileSync(join(repo, 'svc', 'go.mod'), 'module y\n');
    writeFileSync(join(repo, 'index.js'), 'console.log(2)\n');
    git('commit', '-q', '-am', 'two');
    const second = git('rev-parse', 'HEAD');
    writeFileSync(join(repo, 'package.json'), '{"name":"uncommitted"}\n'); // working tree only: not part of any commit

    const gh = new LocalCheckoutGitHubClient({ 'acme/app': repo }, { commands: new NodeCommandRunner() });
    const ctx = tenantContext('t-acme');
    const co = await gh.checkoutFiles!(ctx, 'acme/app', 'main', match);
    try {
      expect(co.commit).toBe(second);
      expect(co.files.map((f) => f.path)).toEqual(['package.json', 'svc/go.mod']);
      expect(co.files[1]!.blobSha).toBe(git('rev-parse', `${second}:svc/go.mod`));
      expect(readdirSync(co.path).sort()).toEqual(['package.json', 'svc']);
      expect(readdirSync(join(co.path, 'svc'))).toEqual(['go.mod']); // the symlink is never written
      expect(readFileSync(join(co.path, 'package.json'), 'utf8')).toBe('{"name":"a"}\n');
      expect((co as unknown as { skipped: unknown }).skipped).toEqual([{ path: 'svc/package.json', reason: 'symlink' }]);
    } finally {
      await co.cleanup();
    }
    expect(existsSync(co.path)).toBe(false);
    const old = await gh.checkoutFiles!(ctx, 'acme/app', first, match);
    expect(readFileSync(join(old.path, 'svc', 'go.mod'), 'utf8')).toBe('module x\n');
    await old.cleanup();

    expect(await gh.changedPaths!(ctx, 'acme/app', first, second)).toEqual(['index.js', 'svc/go.mod']);
    expect(await gh.changedPaths!(ctx, 'acme/app', second, first)).toBeNull(); // not a fast-forward
    expect(await gh.changedPaths!(ctx, 'acme/app', '0'.repeat(40), second)).toBeNull();
    await expect(gh.checkoutFiles!(ctx, 'acme/app', '--output=/tmp/x', match)).rejects.toThrow(/invalid git ref/);
  });

  it('rejects a ref git cannot resolve', async () => {
    const gh = new LocalCheckoutGitHubClient({ 'acme/app': '/repo' }, { commands: new ScriptedCommandRunner({ 'git -C /repo rev-parse *': { exitCode: 1 } }) });
    await expect(gh.checkoutFiles!(tenantContext('t-acme'), 'acme/app', 'nope', match)).rejects.toThrow(/cannot resolve/);
  });
});
