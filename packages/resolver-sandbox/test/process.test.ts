import { describe, expect, it } from 'vitest';
import { dockerClientEnv, NodeCappedProcessRunner } from '../src/index.js';

const node = process.execPath;

describe('NodeCappedProcessRunner (local child processes, no Docker)', () => {
  const runner = new NodeCappedProcessRunner();

  it('stops reading at the cap, calls onAbort and kills the child', async () => {
    let aborted = 0;
    const res = await runner.run({
      bin: node, args: ['-e', 'const b = Buffer.alloc(1 << 20, 65); const w = () => process.stdout.write(b, w); w()'],
      timeoutMs: 60_000, maxStdoutBytes: 4 << 20, env: {}, onAbort: async () => { aborted++; },
    });
    expect(res.stdoutTruncated).toBe(true);
    expect(res.stdout.length).toBe(4 << 20);
    expect(aborted).toBe(1);
  });

  it('times out', async () => {
    const res = await runner.run({ bin: node, args: ['-e', 'setTimeout(() => {}, 60000)'], timeoutMs: 300, maxStdoutBytes: 1024, env: {} });
    expect(res.timedOut).toBe(true);
    expect(res.exitCode).toBeNull();
  });

  it('passes stdin, discards stderr, inherits no env', async () => {
    process.env.CVC_TEST_SECRET = 'x';
    const res = await runner.run({
      bin: node, args: ['-e', 'process.stdin.pipe(process.stdout); console.error("noise"); process.stdout.write(String(process.env.CVC_TEST_SECRET))'],
      stdin: 'in:', timeoutMs: 10_000, maxStdoutBytes: 1024, env: {},
    });
    expect(res).toMatchObject({ exitCode: 0, stdoutTruncated: false, timedOut: false, stderrBytes: 6 });
    expect(res.stdout).toBe('undefinedin:');
  });

  it('a missing binary is exit 127, not a throw', async () => {
    expect((await runner.run({ bin: '/nonexistent/docker', args: [], timeoutMs: 1000, maxStdoutBytes: 10, env: {} })).exitCode).toBe(127);
  });

  it('the docker client gets only daemon-address variables', () => {
    expect(dockerClientEnv({ PATH: '/bin', DOCKER_HOST: 'unix:///x', GITHUB_TOKEN: 't', DATABASE_URL: 'd', AWS_SECRET_ACCESS_KEY: 'k' })).toEqual({ PATH: '/bin', DOCKER_HOST: 'unix:///x' });
  });
});
