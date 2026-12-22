/**
 * WP-95 CLI polish (src/main.ts): one clear line per known error with its exit code (the stack only with DEBUG=1),
 * --fail-on (exit 4), HTTPS_PROXY honoured (NODE_USE_ENV_PROXY), and a folder that is not a Git checkout.
 * Real CLI processes (node + tsx), hermetic: --offline never uses the network.
 */
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Priority } from '@cvecatcher/contracts';
import { CdxgenNotInstalledError, SbomGenerationError } from '@cvecatcher/inventory';

globalThis.__vcCliNoAutorun = true;
const { EXIT_FAIL_ON, NO_REVISION_NOTE, UsageError, describeError, failOnMatches, parseFailOn, proxyReexecEnv, withRevisionNote } = await import('../src/main.js');

const MAIN = fileURLToPath(new URL('../src/main.ts', import.meta.url));
const cliDir = fileURLToPath(new URL('..', import.meta.url));
/** No proxy unless a test sets one (the re-exec is tested on its own); DEBUG unset. */
const baseEnv = (): NodeJS.ProcessEnv => {
  const e = { ...process.env };
  for (const k of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NODE_USE_ENV_PROXY', 'DEBUG']) delete e[k];
  return e;
};
const cli = (args: string[], env: NodeJS.ProcessEnv = baseEnv(), cwd = cliDir) =>
  promisify(execFile)(process.execPath, ['--import', 'tsx', MAIN, ...args], { env, cwd, timeout: 120_000 })
    .then((r) => ({ code: 0, stdout: r.stdout, stderr: r.stderr }), (e: { code: number; stdout: string; stderr: string }) => ({ code: e.code, stdout: e.stdout, stderr: e.stderr }));

const p = (tier: Priority['tier']): Priority => ({ score: 50, tier, factors: {} as Priority['factors'] });

describe('--fail-on', () => {
  const findings = [
    { priority: p('low'), kev: false },
    { priority: p('medium'), kev: false },
    { priority: p('high'), kev: true },
  ];
  it.each([
    ['critical', 0], ['high', 1], ['medium', 2], ['low', 3], ['kev', 1],
  ] as const)('%s matches %i findings', (level, n) => {
    expect(failOnMatches(findings, level)).toBe(n);
  });
  it('rejects other values as a usage error', () => {
    expect(parseFailOn(undefined)).toBeUndefined();
    expect(parseFailOn('high')).toBe('high');
    expect(() => parseFailOn('severe')).toThrow(UsageError);
    expect(EXIT_FAIL_ON).toBe(4);
  });
});

describe('HTTPS_PROXY', () => {
  it('re-runs with NODE_USE_ENV_PROXY=1 only when a proxy variable is set and the flag is not', () => {
    expect(proxyReexecEnv({ HTTPS_PROXY: 'http://proxy:3128' })).toEqual({ HTTPS_PROXY: 'http://proxy:3128', NODE_USE_ENV_PROXY: '1' });
    expect(proxyReexecEnv({ http_proxy: 'http://proxy:3128' })?.['NODE_USE_ENV_PROXY']).toBe('1');
    expect(proxyReexecEnv({ HTTPS_PROXY: 'http://proxy:3128', NODE_USE_ENV_PROXY: '1' })).toBeNull(); // already the child
    expect(proxyReexecEnv({ HTTPS_PROXY: 'http://proxy:3128', NODE_USE_ENV_PROXY: '0' })).toBeNull(); // the user's explicit choice
    expect(proxyReexecEnv({ HTTPS_PROXY: ' ' })).toBeNull();
    expect(proxyReexecEnv({})).toBeNull();
  });
  it('the re-run is transparent: same output and exit code', async () => {
    const env = { ...baseEnv(), HTTPS_PROXY: 'http://127.0.0.1:9' };
    const help = await cli(['--help'], env);
    expect(help.code).toBe(0);
    expect(help.stderr.match(/Usage: cvecatcher scan <path>/g)).toHaveLength(1);
    expect((await cli(['scan', '.', '--fail-on', 'severe'], env)).code).toBe(2);
  }, 60_000);
});

describe('errors: one line and the exit code; the stack only with DEBUG=1', () => {
  it('describeError', () => {
    const usage = describeError(new UsageError('--fail-on must be ...'), false);
    expect(usage).toEqual({ code: 2, lines: ['cvecatcher: --fail-on must be ... (exit 2)', 'Run cvecatcher --help for usage.'] });
    expect(describeError(new CdxgenNotInstalledError('cdxgen'), false).code).toBe(3);
    expect(describeError(new CdxgenNotInstalledError('cdxgen'), false).lines).toHaveLength(1);
    const tool = describeError(new SbomGenerationError('cdxgen', 'exit code 2', 2, 'line a\nline b'), false);
    expect(tool.lines).toEqual(['cvecatcher: cdxgen failed: exit code 2 (exit 1)', 'Run again with DEBUG=1 for details.']);
    const crash = describeError(new TypeError('x is undefined'), false);
    expect(crash.lines).toEqual(['cvecatcher: x is undefined (exit 1)', 'An unexpected error; run again with DEBUG=1 for the stack trace.']);
    const debug = describeError(new TypeError('x is undefined'), true);
    expect(debug.lines[1]).toContain('at ');
  });

  it('a missing folder: one line, exit 2, no stack', async () => {
    const r = await cli(['scan', '/nonexistent/vc-wp95', '--offline']);
    expect(r.code).toBe(2);
    expect(r.stderr.trim().split('\n')).toEqual(['cvecatcher: /nonexistent/vc-wp95 is not a directory (exit 2)', 'Run cvecatcher --help for usage.']);
  }, 60_000);

  it('bad option values are usage errors (exit 2), with the stack under DEBUG=1', async () => {
    for (const args of [['scan', '.', '--fail-on', 'severe'], ['scan', '.', '--inventory', 'magic'], ['scan', '.', '--bogus'], ['scan', '.', '--env', 'qa']]) {
      const r = await cli(args);
      expect(r.code, args.join(' ')).toBe(2);
      expect(r.stderr, args.join(' ')).not.toMatch(/\n\s+at /);
      expect(r.stderr.split('\n')[0]).toMatch(/^cvecatcher: .* \(exit 2\)$/);
    }
    const debug = await cli(['scan', '.', '--fail-on', 'severe'], { ...baseEnv(), DEBUG: '1' });
    expect(debug.code).toBe(2);
    expect(debug.stderr).toMatch(/\n\s+at /);
  }, 120_000);

  it('--help documents --fail-on, exit code 4 and DEBUG=1', async () => {
    const r = await cli(['--help']);
    expect(r.code).toBe(0);
    for (const s of ['--fail-on critical|high|medium|low|kev', '4 --fail-on matched', 'DEBUG=1', 'HTTPS_PROXY', 'not a Git checkout']) expect(r.stderr).toContain(s);
  }, 60_000);
});

describe('a folder that is not a Git checkout', () => {
  let dir: string;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'vc-wp95-cli-'));
    await writeFile(join(dir, 'package.json'), '{"name":"x","version":"1.0.0"}');
  });
  afterAll(async () => { await rm(dir, { recursive: true, force: true }); });

  it('is scanned (no crash): empty revision in the JSON, a note under the report title', async () => {
    const out = join(dir, 'report');
    const r = await cli(['scan', dir, '--offline', '--inventory', 'readers', '--db', join(dir, 'db'), '--out', out, '--fail-on', 'low']);
    expect(r.stderr).not.toMatch(/\n\s+at /);
    expect(r.code).toBe(0); // no findings: --fail-on low passes
    expect(r.stderr).toContain(`Note: ${NO_REVISION_NOTE}`);
    expect(r.stderr).toContain('--fail-on low: no findings at low priority or above');
    const json = JSON.parse(await readFile(`${out}.json`, 'utf8')) as { sourceRevision: string };
    expect(json.sourceRevision).toBe('');
    const md = await readFile(`${out}.md`, 'utf8');
    expect(md).toContain('not a Git checkout with a commit');
    expect(md).not.toContain('at revision');
  }, 120_000);

  it('withRevisionNote: only for a folder without revision, right under the title', () => {
    expect(withRevisionNote('# Report\nbody', { sourceRevision: 'abc' })).toBe('# Report\nbody');
    expect(withRevisionNote('# Report\nbody', { sourceRevision: '' }, 'nginx:1')).toBe('# Report\nbody');
    expect(withRevisionNote('# Report\nbody', { sourceRevision: '' }).split('\n').slice(0, 3)).toEqual(['# Report', '', `> **Note**: The scanned folder is not a Git checkout with a commit (e.g. an unpacked archive), so this report has no revision.`]);
  });
});
