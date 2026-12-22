import { chmod, mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { join } from 'node:path';
import type { CommandRunner, Logger, RepoFileEntry } from '@cvecatcher/contracts';
import { classifyEntry, parseLsTreeZ, type FileCheckoutSkip } from '../github/files.js';
import type { GitCredential } from './credentials.js';
import { cmp, once, SHA_RE } from './validate.js';

/** What checkoutFiles returns on every host: the contract's shape plus `skipped` (always set) and how it was fetched. */
export interface GitFileCheckout {
  path: string;
  commit: string;
  files: RepoFileEntry[];
  skipped: FileCheckoutSkip[];
  via: 'api' | 'partial-clone';
  cleanup(): Promise<void>;
}

export interface ParsedGitUrl {
  transport: 'https' | 'ssh';
  host: string;
  /** Repository path without leading '/' and without a trailing '.git'. */
  path: string;
  /** The URL as git gets it. */
  url: string;
}

/**
 * Validates a clone URL for the generic host: https://host/path, ssh://[user@]host[:port]/path or scp-like
 * user@host:path. Rejects every other transport (file, ext, git), credentials embedded in the URL, option-like values,
 * and (unless `allowPrivateHosts`) loopback, link-local and private addresses, so a user-supplied URL cannot make the
 * worker reach internal services.
 */
export function parseGitUrl(raw: string, opts: { allowPrivateHosts?: boolean } = {}): ParsedGitUrl {
  if (typeof raw !== 'string' || raw.length > 2048 || raw.startsWith('-') || /[\s\x00-\x1f\x7f\\]/.test(raw)) throw new Error('invalid git URL');
  // URL parsing would silently resolve dot segments, but git receives the raw string: refuse them outright.
  if (/(^|[/:])\.\.?(\/|$)/.test(raw.replace(/^[a-z]+:\/\//i, '')) || /%2e/i.test(raw)) throw new Error('invalid git URL');
  let transport: 'https' | 'ssh';
  let host: string;
  let path: string;
  const scp = /^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+):(?!\/\/)(.+)$/.exec(raw);
  if (scp) {
    transport = 'ssh';
    host = scp[2]!;
    path = scp[3]!;
  } else {
    let u: URL;
    try {
      u = new URL(raw);
    } catch {
      throw new Error('invalid git URL');
    }
    if (u.protocol === 'https:') {
      transport = 'https';
      if (u.username || u.password) throw new Error('git URL must not embed credentials; store them on the connection');
    } else if (u.protocol === 'ssh:') {
      transport = 'ssh';
      if (u.password) throw new Error('git URL must not embed credentials; store them on the connection');
    } else throw new Error('git URL must use https or ssh');
    if (u.search || u.hash) throw new Error('git URL must not have a query or fragment');
    host = u.hostname;
    path = decodeURIComponent(u.pathname);
  }
  host = host.toLowerCase().replace(/^\[|\]$/g, '');
  path = path.replace(/^\/+/, '').replace(/\/+$/, '').replace(/\.git$/, '');
  if (!host || !path || path.split('/').some((s) => s === '' || s === '.' || s === '..' || s.startsWith('-'))) throw new Error('invalid git URL');
  if (!opts.allowPrivateHosts && isPrivateHost(host)) throw new Error('git URL points to a private or local address');
  return { transport, host, path, url: raw };
}

/** The eight 16-bit groups of a valid IPv6 literal (a dotted IPv4 tail becomes two groups), or null. */
function ipv6Groups(ip: string): number[] | null {
  let s = ip.replace(/%.*$/, '');
  const m = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s);
  if (m) {
    const [a, b, c, d] = m.slice(1).map(Number) as [number, number, number, number];
    s = `${s.slice(0, m.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head = '', tail] = s.split('::');
  const parse = (x: string) => (x ? x.split(':').map((g) => parseInt(g, 16)) : []);
  const h = parse(head);
  const t = tail === undefined ? [] : parse(tail);
  const groups = tail === undefined ? h : [...h, ...new Array<number>(Math.max(0, 8 - h.length - t.length)).fill(0), ...t];
  return groups.length === 8 && groups.every((x) => Number.isInteger(x)) ? groups : null;
}

/** Loopback, link-local, private (RFC 1918 / ULA), CGNAT, unspecified and single-label/local names. */
export function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal') || !h.includes('.') && isIP(h) === 0) return true;
  const v = isIP(h);
  if (v === 4) {
    const [a, b] = h.split('.').map(Number) as [number, number];
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  if (v === 6) {
    if (h === '::' || h === '::1') return true;
    if (/^f[cd]/.test(h) || /^fe[89ab]/.test(h)) return true;
    // An address that embeds an IPv4 address (mapped, compatible, NAT64, 6to4) is judged by the embedded one. The URL
    // parser prints them in hex form (`::ffff:7f00:1`).
    const g = ipv6Groups(h);
    if (!g) return true;
    const v4 = (hi: number, lo: number) => isPrivateHost(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
    if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) return v4(g[6]!, g[7]!);
    if (g[0] === 0x64 && g[1] === 0xff9b) return v4(g[6]!, g[7]!);
    if (g[0] === 0x2002) return v4(g[1]!, g[2]!);
    return false;
  }
  return false;
}

export interface GitAuthEnv {
  env: Record<string, string>;
  cleanup(): Promise<void>;
}

/** Base env for every git call: no prompts, no system config, only https/ssh transports (no ext::, file::). */
export const GIT_BASE_ENV: Readonly<Record<string, string>> = Object.freeze({
  GIT_TERMINAL_PROMPT: '0',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_ALLOW_PROTOCOL: 'https:ssh',
});

/**
 * git env carrying a credential, never through argv or the remote URL:
 * - HTTPS: an `http.<origin>/.extraheader` (`authorization`, computed by the provider) via GIT_CONFIG_* env.
 * - SSH: the deploy key written to a 0600 file in a fresh 0700 temp dir, used through GIT_SSH_COMMAND with
 *   IdentitiesOnly; the host key is pinned when the credential carries `knownHosts` (else the first key is accepted).
 * `cleanup()` removes the key; call it in a finally.
 */
export async function gitAuthEnv(
  url: ParsedGitUrl, credential: GitCredential | null, authorization: string | null, root: string, logger: Logger,
): Promise<GitAuthEnv> {
  const env: Record<string, string> = { ...GIT_BASE_ENV };
  if (url.transport === 'https') {
    if (authorization) {
      const origin = new URL(url.url).origin;
      Object.assign(env, { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: `http.${origin}/.extraheader`, GIT_CONFIG_VALUE_0: `AUTHORIZATION: ${authorization}` });
    }
    return { env, cleanup: async () => {} };
  }
  if (credential?.kind !== 'ssh') throw new Error('an SSH git URL needs a deploy-key connection');
  const dir = await mkdtemp(join(root, 'vc-ssh-'));
  const cleanup = once(() => rm(dir, { recursive: true, force: true }));
  try {
    await chmod(dir, 0o700);
    const keyFile = join(dir, 'id');
    await writeFile(keyFile, credential.privateKey.endsWith('\n') ? credential.privateKey : `${credential.privateKey}\n`, { mode: 0o600, flag: 'wx' });
    const knownHosts = join(dir, 'known_hosts');
    await writeFile(knownHosts, credential.knownHosts ?? '', { mode: 0o600, flag: 'wx' });
    if (!credential.knownHosts) logger.warn('git ssh: no known_hosts pinned for this connection; accepting the first host key', { host: url.host });
    const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
    env.GIT_SSH_COMMAND = [
      'ssh', '-F', '/dev/null', '-i', q(keyFile), '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', `UserKnownHostsFile=${q(knownHosts)}`,
      '-o', `StrictHostKeyChecking=${credential.knownHosts ? 'yes' : 'accept-new'}`,
    ].join(' ');
    return { env, cleanup };
  } catch (e) {
    await cleanup();
    throw e;
  }
}

export interface GitCheckoutOptions {
  commands: CommandRunner;
  logger: Logger;
  /** Label for logs and errors (repo name; never the URL, which may be private). */
  label: string;
  url: string;
  /** Branch, tag or sha; undefined = the remote's HEAD. */
  ref?: string;
  env: Record<string, string>;
  root: string;
  maxFileBytes: number;
  maxCheckoutBytes: number;
}

/** Paths per `git checkout <commit> -- <paths>` call (argv stays far below ARG_MAX). */
const CHECKOUT_BATCH = 200;
/** Blob ids per prefetch. */
const PREFETCH_BATCH = 1000;

/**
 * Only the files matching `match`, without a full checkout: a blob-less, depth-1 fetch of one commit (trees only,
 * equivalent to `git clone --filter=blob:none --no-checkout --depth 1`, but it also takes a commit sha), then the
 * matching blobs are prefetched in batches and checked out by literal path (GIT_LITERAL_PATHSPECS, a sparse checkout
 * of exactly those paths). GIT_DIR lives outside the returned directory and is deleted before returning.
 */
export async function gitCheckoutFiles(o: GitCheckoutOptions, match: (path: string) => boolean): Promise<GitFileCheckout> {
  const dir = await mkdtemp(join(o.root, 'vc-files-'));
  const gitDir = await mkdtemp(join(o.root, 'vc-gitdir-'));
  const cleanup = once(() => rm(dir, { recursive: true, force: true }));
  const env = { ...o.env, GIT_DIR: gitDir, GIT_WORK_TREE: dir, GIT_LITERAL_PATHSPECS: '1' };
  const git = gitStep(o, dir, env, 'git partial clone step failed');
  try {
    await git('init', ['init', '-q']);
    await git('remote', ['remote', 'add', 'origin', o.url]);
    await git('fetch', ['fetch', '-q', '--filter=blob:none', '--depth', '1', '--no-tags', 'origin', o.ref ?? 'HEAD']);
    const commit = (await git('rev-parse', ['rev-parse', 'FETCH_HEAD^{commit}'])).trim().toLowerCase();
    if (!SHA_RE.test(commit)) throw new Error(`partial clone of ${o.label} returned a malformed commit`);
    const entries = parseLsTreeZ(await git('ls-tree', ['ls-tree', '-r', '-z', '--full-tree', commit]));
    const skipped: FileCheckoutSkip[] = [];
    const write: { path: string; sha: string }[] = [];
    for (const e of entries) {
      const c = classifyEntry(e, match);
      if (c === 'write') write.push({ path: e.path, sha: e.sha });
      else if (c !== 'ignore') skipped.push({ path: e.path, reason: c });
    }
    write.sort((a, b) => cmp(a.path, b.path));
    const oids = [...new Set(write.map((f) => f.sha))].sort();
    for (let i = 0; i < oids.length; i += PREFETCH_BATCH) {
      await git('prefetch', [
        '-c', 'fetch.negotiationAlgorithm=noop', 'fetch', '-q', '--no-tags', '--no-write-fetch-head', '--recurse-submodules=no', '--filter=blob:none', 'origin',
        ...oids.slice(i, i + PREFETCH_BATCH),
      ]);
    }
    for (let i = 0; i < write.length; i += CHECKOUT_BATCH) {
      await git('checkout', ['checkout', '-q', commit, '--', ...write.slice(i, i + CHECKOUT_BATCH).map((f) => f.path)]);
    }
    await rm(gitDir, { recursive: true, force: true });
    const files: RepoFileEntry[] = [];
    let bytes = 0;
    for (const f of write) {
      const full = join(dir, f.path);
      const st = await stat(full).catch(() => null);
      if (!st?.isFile()) throw new Error(`partial clone of ${o.label} did not produce an expected file`);
      if (st.size > o.maxFileBytes) {
        await rm(full, { force: true });
        skipped.push({ path: f.path, reason: 'too-large' });
        continue;
      }
      bytes += st.size;
      files.push({ path: f.path, blobSha: f.sha, size: st.size });
    }
    if (bytes > o.maxCheckoutBytes) throw new Error(`dependency files of ${o.label} exceed the checkout size cap`);
    o.logger.info('dependency files checked out', { repo: o.label, via: 'partial-clone', files: files.length, bytes, skipped: skipped.length });
    return { path: dir, commit, files, skipped: skipped.sort((a, b) => cmp(a.path, b.path)), via: 'partial-clone', cleanup };
  } catch (e) {
    await cleanup();
    throw e;
  } finally {
    await rm(gitDir, { recursive: true, force: true });
  }
}

/** Full depth-1 checkout of one ref (only for vendored C/C++ scans and callers without checkoutFiles). */
export async function gitShallowCheckout(o: Omit<GitCheckoutOptions, 'maxFileBytes' | 'maxCheckoutBytes'>): Promise<{ path: string; cleanup(): Promise<void> }> {
  const dir = await mkdtemp(join(o.root, 'vc-checkout-'));
  const cleanup = once(() => rm(dir, { recursive: true, force: true }));
  const git = gitStep(o, dir, o.env, 'git checkout step failed');
  try {
    await git('init', ['init', '-q']);
    await git('remote', ['remote', 'add', 'origin', o.url]);
    await git('fetch', ['fetch', '-q', '--depth', '1', '--no-tags', 'origin', o.ref ?? 'HEAD']);
    await git('checkout', ['checkout', '-q', '--detach', 'FETCH_HEAD']);
  } catch (e) {
    await cleanup();
    throw e;
  }
  o.logger.info('repository checked out', { repo: o.label });
  return { path: dir, cleanup };
}

/** Default branch of a remote (`git ls-remote --symref <url> HEAD`), or null when the remote does not say. */
export async function gitRemoteDefaultBranch(o: Pick<GitCheckoutOptions, 'commands' | 'logger' | 'label' | 'url' | 'env' | 'root'>): Promise<string | null> {
  const r = await o.commands.run({ bin: 'git', args: ['ls-remote', '--symref', '--', o.url, 'HEAD'], cwd: o.root, env: o.env, timeoutMs: 60_000 });
  if (r.exitCode !== 0) {
    o.logger.warn('git ls-remote failed', { repo: o.label, exitCode: r.exitCode });
    throw new Error(`git ls-remote of ${o.label} failed (exit ${r.exitCode})`);
  }
  const m = /^ref: refs\/heads\/(\S+)\s+HEAD$/m.exec(r.stdout);
  return m ? m[1]! : null;
}

function gitStep(o: Pick<GitCheckoutOptions, 'commands' | 'logger' | 'label'>, cwd: string, env: Record<string, string>, failMsg: string) {
  return async (step: string, args: string[]) => {
    const r = await o.commands.run({ bin: 'git', args, cwd, env, timeoutMs: 10 * 60_000 });
    if (r.exitCode !== 0) {
      o.logger.warn(failMsg, { repo: o.label, step, exitCode: r.exitCode }); // stderr may echo content or URLs
      throw new Error(`git ${step} of ${o.label} failed (exit ${r.exitCode})`);
    }
    return r.stdout;
  };
}
