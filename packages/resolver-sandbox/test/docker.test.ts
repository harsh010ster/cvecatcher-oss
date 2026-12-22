import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS, dockerRunArgs, DockerResolverSandbox, isLockedDownNetwork, type ResolutionUnit } from '../src/index.js';
import { FakeDocker, healthyDocker, lib, resultLine, testCtx, type LogLine } from './helpers.js';

const spec = { name: 'cvc-resolve-x', image: 'img:1', network: 'net', runtime: 'runsc' as const, proxy: { host: 'egress', port: 3128 }, limits: DEFAULT_LIMITS };
const unit: ResolutionUnit = { tool: 'pip', root: '', manifest: 'requirements.txt' };
const files = [{ path: 'requirements.txt', content: 'flask\n' }, { path: 'app.py', content: 'SECRET_SOURCE = 1' }];
const flag = (args: string[], name: string) => args.flatMap((a, i) => (a === name ? [args[i + 1]] : []));

describe('dockerRunArgs (hardening, flag by flag)', () => {
  const args = dockerRunArgs(spec);
  it('isolates: gVisor runtime, internal network, non-root, no capabilities, no new privileges, read-only root', () => {
    expect(args).toContain('--runtime=runsc');
    expect(flag(args, '--network')).toEqual(['net']);
    expect(flag(args, '--user')).toEqual(['65532:65532']);
    expect(flag(args, '--cap-drop')).toEqual(['ALL']);
    expect(flag(args, '--security-opt')).toEqual(['no-new-privileges=true']);
    expect(args).toContain('--read-only');
    expect(args).toContain('--rm');
    expect(flag(args, '--log-driver')).toEqual(['none']);
    expect(flag(args, '--pull')).toEqual(['never']);
  });
  it('never weakens: no privileged, no unconfined seccomp, no mounts, no host namespaces, no devices, no cap-add', () => {
    const joined = args.join(' ');
    for (const bad of ['--privileged', '-v', '--volume', '--mount', '--pid', '--userns', '--device', '--cap-add', '--add-host', '--env-file', '--uts', '--cgroupns'])
      expect(args.some((a) => a === bad || a.startsWith(`${bad}=`)), bad).toBe(false);
    for (const bad of ['unconfined', 'docker.sock', '--network host', '--network=host', 'seccomp='])
      expect(joined.includes(bad), bad).toBe(false);
  });
  it('limits CPU, memory (no swap), pids, files, core dumps, and tmpfs sizes', () => {
    expect(flag(args, '--cpus')).toEqual(['2']);
    expect(flag(args, '--memory')).toEqual(['3072m']);
    expect(flag(args, '--memory-swap')).toEqual(['3072m']);
    expect(flag(args, '--pids-limit')).toEqual(['512']);
    expect(flag(args, '--ulimit')).toEqual(['nofile=4096:4096', 'core=0:0']);
    expect(flag(args, '--tmpfs')).toEqual(['/work:rw,nosuid,nodev,size=2048m,mode=1777', '/tmp:rw,nosuid,nodev,noexec,size=256m,mode=1777']);
  });
  it('env is an explicit allow-list: the proxy and fixed settings only', () => {
    expect(flag(args, '--env').map((e) => e?.split('=')[0])).toEqual(['HOME', 'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NO_PROXY', 'CVC_PROXY_HOST', 'CVC_PROXY_PORT', 'CVC_TIMEOUT_SEC']);
    expect(args.at(-1)).toBe('img:1');
  });
  it('requires a locked-down network', () => {
    expect(isLockedDownNetwork('true true false\n')).toBe(true);
    for (const s of ['false true false', 'true <no value> false', 'true true true', 'true false false']) expect(isLockedDownNetwork(s), s).toBe(false);
  });
});

describe('DockerResolverSandbox', () => {
  const good = (req: { stdin?: string }) => {
    const { nonce } = JSON.parse(req.stdin ?? '{}') as { nonce: string };
    return { stdout: resultLine(nonce, { tool: 'pip', status: 'ok', toolVersion: 'uv 0.13.12', bom: { bomFormat: 'CycloneDX', specVersion: '1.6', components: [lib('flask', 'flask', '3.0.3', [['cvc:direct', 'true']])] } }) };
  };

  it('sends only the selected inputs on stdin, uses runsc when available, and logs no content', async () => {
    const docker = healthyDocker(good, '{"runc":{},"runsc":{"path":"/usr/bin/runsc"}}');
    const lines: LogLine[] = [];
    let n = 0;
    const sb = new DockerResolverSandbox({ process: docker, random: () => `r${n++}`, dockerEnv: { PATH: '/usr/bin' } });
    const o = await sb.resolve(testCtx(lines), unit, files);
    expect(o).toMatchObject({ status: 'resolved', label: 'resolved', tool: 'uv 0.13.12', packages: [{ name: 'flask', version: '3.0.3', direct: true }] });
    const run = docker.calls.find((c) => c.args[0] === 'run');
    expect(run?.args).toContain('--runtime=runsc');
    expect(run?.env).toEqual({ PATH: '/usr/bin' });
    const payload = JSON.parse(run?.stdin ?? '') as { files: { path: string }[]; nonce: string };
    expect(payload.files.map((f) => f.path)).toEqual(['requirements.txt']);
    expect(JSON.stringify(lines)).not.toMatch(/flask\\n|SECRET_SOURCE|requirements\.txt/);
  });

  it('refuses to run without gVisor when required', async () => {
    const sb = new DockerResolverSandbox({ process: healthyDocker(good), requireGvisor: true });
    expect(await sb.resolve(testCtx(), unit, files)).toMatchObject({ status: 'failed', reason: 'sandbox-unavailable' });
  });

  it.each([
    ['no daemon', (a: string) => (a === 'info' ? { exitCode: 1 } : {})],
    ['no image', (a: string) => (a === 'info' ? { stdout: '{}' } : a === 'image' ? { exitCode: 1 } : {})],
    ['a network that reaches the host', (a: string) => (a === 'info' ? { stdout: '{}' } : a === 'network' ? { stdout: 'true <no value> false' } : {})],
  ])('is unavailable with %s (a gap, not a crash), and never runs a container', async (_, answer) => {
    const docker = new FakeDocker((req) => answer(req.args[0] ?? ''));
    const o = await new DockerResolverSandbox({ process: docker }).resolve(testCtx(), unit, files);
    expect(o).toMatchObject({ status: 'failed', reason: 'sandbox-unavailable' });
    expect(docker.calls.some((c) => c.args[0] === 'run')).toBe(false);
  });

  it.each([
    ['timeout', { timedOut: true, exitCode: null }, 'timeout'],
    ['output over the cap', { stdoutTruncated: true, exitCode: null }, 'output-too-large'],
    ['OOM / pids kill', { exitCode: 137 }, 'resource-limit'],
    ['docker run failure', { exitCode: 125 }, 'sandbox-unavailable'],
    ['garbage output', { exitCode: 0, stdout: 'hello' }, 'invalid-output'],
  ] as const)('%s fails closed as %s and kills/removes the container', async (_, res, reason) => {
    const docker = healthyDocker(() => res);
    const o = await new DockerResolverSandbox({ process: docker, random: () => 'fixed' }).resolve(testCtx(), unit, files);
    expect(o).toMatchObject({ status: 'failed', reason });
    if ('timedOut' in res || 'stdoutTruncated' in res) {
      expect(docker.calls.map((c) => c.args.join(' '))).toContain('kill cvc-resolve-fixed');
      expect(docker.calls.map((c) => c.args.join(' '))).toContain('rm -f cvc-resolve-fixed');
    }
  });

  it('input over the caps never reaches Docker', async () => {
    const docker = healthyDocker(good);
    const o = await new DockerResolverSandbox({ process: docker, inputCaps: { maxFileBytes: 2, maxTotalBytes: 10, maxFiles: 10 } }).resolve(testCtx(), unit, files);
    expect(o).toMatchObject({ status: 'failed', reason: 'input-too-large' });
    expect(docker.calls).toHaveLength(0);
  });

  it('a nonce from another run is rejected', async () => {
    const docker = healthyDocker(() => ({ stdout: resultLine('other', { tool: 'pip', status: 'ok' }) }));
    expect(await new DockerResolverSandbox({ process: docker }).resolve(testCtx(), unit, files)).toMatchObject({ status: 'failed', reason: 'invalid-output' });
  });
});
