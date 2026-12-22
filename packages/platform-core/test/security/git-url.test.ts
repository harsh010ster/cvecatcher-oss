/**
 * WP-110 attack tests: the worker's last line of defence before `git` runs on a user-supplied clone URL
 * (GenericGitClient -> parseGitUrl / gitAuthEnv / GIT_BASE_ENV).
 *
 * Threats: a tenant adds a repo URL that makes the worker run arbitrary commands through git transports (ext::, fd::,
 * file://), inject git options (`-u...`, `--upload-pack`), traverse paths, embed credentials, or reach loopback,
 * private and metadata addresses; a credential leaks onto argv (visible in `ps`) or to another origin.
 *
 * Known limit: the worker does no DNS check and no address pinning at clone time (the API checks the name when a
 * repository is added), and git follows the initial redirect. See docs/security/README.md.
 */
import { tmpdir } from 'node:os';
import { describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { GIT_BASE_ENV, gitAuthEnv, isPrivateHost, parseGitUrl } from '../../src/git/git.js';

const refuse = (u: string) => {
  try {
    parseGitUrl(u);
    return 'accepted';
  } catch (e) {
    return (e as Error).message;
  }
};

describe('transports and option injection', () => {
  it.each([
    ['ext::sh -c touch% /tmp/pwned'], ['ext::sh'], ['fd::3'], ['file:///etc/passwd'], ['git://example.com/a/b'], ['http://example.com/a/b'],
    ['ftp://example.com/a/b'], ['-uhttps://example.com/a/b'], ['--upload-pack=touch /tmp/x'], ['https://example.com/a/b --upload-pack=x'],
    ['https://example.com/-oProxyCommand=x/b'], ['ssh://-oProxyCommand=x/a/b'], ['https://example.com/a/b\nhttps://evil'], ['https://example.com/a\\b'],
  ])('%j is refused', (u) => {
    expect(refuse(u)).not.toBe('accepted');
  });

  it.each([
    ['https://example.com/a/../b'], ['https://example.com/a/%2e%2e/b'], ['https://example.com/a/%2E/b'], ['git@example.com:../etc'], ['https://example.com/a/./b'],
  ])('%j: dot segments are refused (git would get the raw string)', (u) => {
    expect(refuse(u)).toBe('invalid git URL');
  });

  it.each([['https://user:pw@example.com/a/b'], ['https://token@example.com/a/b'], ['ssh://git:pw@example.com/a/b'], ['https://example.com/a/b?private_token=x'], ['https://example.com/a/b#x']])(
    '%j: credentials, queries and fragments are refused',
    (u) => {
      expect(refuse(u)).not.toBe('accepted');
    },
  );

  it('every git call runs with only https and ssh allowed, no system config and no prompts', () => {
    expect(GIT_BASE_ENV).toMatchObject({ GIT_ALLOW_PROTOCOL: 'https:ssh', GIT_CONFIG_NOSYSTEM: '1', GIT_TERMINAL_PROMPT: '0' });
    expect(Object.isFrozen(GIT_BASE_ENV)).toBe(true);
  });
});

describe('private, loopback and metadata hosts', () => {
  it.each([
    ['https://127.0.0.1/a/b'], ['https://127.1/a/b'], ['https://2130706433/a/b'], ['https://0x7f000001/a/b'], ['https://0177.0.0.1/a/b'], ['https://0.0.0.0/a/b'],
    ['https://10.0.0.1/a/b'], ['https://172.16.5.4/a/b'], ['https://192.168.1.1/a/b'], ['https://100.64.0.1/a/b'], ['https://169.254.169.254/a/b'],
    ['https://[::1]/a/b'], ['https://[::]/a/b'], ['https://[fd00:ec2::254]/a/b'], ['https://[fe80::1]/a/b'], ['https://[fc00::1]/a/b'],
    ['https://localhost/a/b'], ['https://git.localhost/a/b'], ['https://metadata.google.internal/a/b'], ['https://gitea.local/a/b'], ['https://gitserver/a/b'],
    ['git@169.254.169.254:a/b'], ['git@10.0.0.1:a/b'], ['ssh://git@[::1]/a/b'], ['ssh://git@127.0.0.1:2222/a/b'],
  ])('%s is refused', (u) => {
    expect(refuse(u)).toMatch(/private or local address/);
  });

  it('self-hosted deployments may opt in to private hosts explicitly', () => {
    expect(parseGitUrl('https://10.0.0.1/a/b', { allowPrivateHosts: true }).host).toBe('10.0.0.1');
  });

  it('public hosts and IPv4-mapped public addresses pass', () => {
    expect(isPrivateHost('github.com')).toBe(false);
    expect(isPrivateHost('140.82.113.3')).toBe(false);
    expect(isPrivateHost('::ffff:140.82.113.3')).toBe(false);
    expect(isPrivateHost('2606:50c0:8000::153')).toBe(false);
  });

  it.each([
    ['::ffff:127.0.0.1'], ['::ffff:7f00:1'], ['::ffff:a9fe:a9fe'], ['::7f00:1'], ['64:ff9b::a9fe:a9fe'], ['64:ff9b::10.0.0.1'], ['2002:7f00:1::'], ['2002:c0a8:101::1'],
  ])('%s: an IPv6 address that embeds a private IPv4 address is private', (h) => {
    expect(isPrivateHost(h)).toBe(true);
    expect(refuse(`https://[${h}]/a/b`)).toMatch(/private or local address/);
  });
});

describe('credentials never reach argv or another origin', () => {
  it('an HTTPS credential is an extraheader scoped to the clone URL origin, carried in env only', async () => {
    const url = parseGitUrl('https://git.example.org/team/app.git');
    const auth = await gitAuthEnv(url, null, 'Basic eC1hY2Nlc3MtdG9rZW46c2VjcmV0', tmpdir(), new RecordingLogger());
    expect(auth.env.GIT_CONFIG_KEY_0).toBe('http.https://git.example.org/.extraheader');
    expect(auth.env.GIT_CONFIG_VALUE_0).toBe('AUTHORIZATION: Basic eC1hY2Nlc3MtdG9rZW46c2VjcmV0');
    expect(auth.env.GIT_ALLOW_PROTOCOL).toBe('https:ssh');
    await auth.cleanup();
  });

  it('an SSH URL without a deploy key is refused, and anonymous HTTPS carries no header at all', async () => {
    await expect(gitAuthEnv(parseGitUrl('git@git.example.org:team/app.git'), null, null, tmpdir(), new RecordingLogger())).rejects.toThrow(/deploy-key/);
    const anon = await gitAuthEnv(parseGitUrl('https://git.example.org/team/app'), null, null, tmpdir(), new RecordingLogger());
    expect(Object.keys(anon.env).some((k) => k.startsWith('GIT_CONFIG_KEY'))).toBe(false);
  });

  it('a deploy key lands in a 0600 file inside a fresh 0700 directory, removed by cleanup; ssh ignores user config', async () => {
    const { stat } = await import('node:fs/promises');
    const auth = await gitAuthEnv(parseGitUrl('git@git.example.org:team/app.git'), { kind: 'ssh', privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----', knownHosts: 'git.example.org ssh-ed25519 AAAA' } as never, null, tmpdir(), new RecordingLogger());
    const cmd = auth.env.GIT_SSH_COMMAND!;
    expect(cmd).toContain('-F /dev/null');
    expect(cmd).toContain('StrictHostKeyChecking=yes');
    expect(cmd).toContain('IdentitiesOnly=yes');
    expect(cmd).not.toContain('BEGIN OPENSSH');
    const keyFile = /-i '([^']+)'/.exec(cmd)![1]!;
    expect((await stat(keyFile)).mode & 0o777).toBe(0o600);
    expect((await stat(keyFile.replace(/\/id$/, ''))).mode & 0o777).toBe(0o700);
    await auth.cleanup();
    await expect(stat(keyFile)).rejects.toThrow();
  });
});
