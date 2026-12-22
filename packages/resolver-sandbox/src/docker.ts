/**
 * DockerResolverSandbox, a fresh, locked-down container per resolution (docs/security/resolver-sandbox.md).
 *
 * gVisor (runsc) when the daemon has it, else runc with Docker's default seccomp profile; all capabilities dropped,
 * no-new-privileges, read-only root, tmpfs work dirs, non-root uid, CPU/memory/pids/disk/time limits, an --internal
 * network whose only peer is the egress proxy, no env from the worker, no mounts, --rm and killed by name on timeout.
 * Inputs go in on stdin (JSON), the result comes out on stdout through a byte cap and is validated here.
 */
import { randomBytes } from 'node:crypto';
import type { TenantContext } from '@cvecatcher/contracts';
import { selectInputs, type InputCaps } from './inputs.js';
import { parseSandboxOutput, RESULT_FORMAT, type OutputCaps } from './output.js';
import { dockerClientEnv, NodeCappedProcessRunner, type CappedProcessRunner } from './process.js';
import type { DependencyFile, ResolutionUnit, ResolverSandbox, UnitOutcome } from './types.js';

/** Image tag the deploy/resolver-sandbox Dockerfile builds (pin tool versions there; bump this with it). */
export const RESOLVER_SANDBOX_IMAGE = 'cvecatcher/resolver-sandbox:1';
/** Internal network and egress proxy created by deploy/resolver-sandbox/network.sh. */
export const RESOLVER_SANDBOX_NETWORK = 'cvc-resolver-sandbox';
export const RESOLVER_EGRESS_PROXY = { host: 'cvc-resolver-egress', port: 3128 } as const;
/** uid:gid the image's resolver user has (distroless "nonroot"). */
export const SANDBOX_USER = '65532:65532';

export interface SandboxLimits {
  cpus: number;
  memoryMb: number;
  pids: number;
  /** tmpfs /work (inputs, caches, downloads). */
  workTmpfsMb: number;
  tmpTmpfsMb: number;
  nofile: number;
  timeoutMs: number;
  maxOutputBytes: number;
}

export const DEFAULT_LIMITS: SandboxLimits = {
  cpus: 2,
  memoryMb: 3072,
  pids: 512,
  workTmpfsMb: 2048,
  tmpTmpfsMb: 256,
  nofile: 4096,
  timeoutMs: 10 * 60_000,
  maxOutputBytes: 16 * 1024 * 1024,
};

export type SandboxRuntime = 'runsc' | 'runc';

export interface DockerRunSpec {
  name: string;
  image: string;
  network: string;
  runtime: SandboxRuntime;
  proxy: { host: string; port: number };
  limits: SandboxLimits;
}

/**
 * The full `docker run` argument list. Pure, so the hardening is unit-tested flag by flag. Env is an explicit
 * allow-list: only the proxy address and fixed tool settings, never a value from the worker.
 */
export function dockerRunArgs(s: DockerRunSpec): string[] {
  const l = s.limits;
  const proxyUrl = `http://${s.proxy.host}:${s.proxy.port}`;
  const env: [string, string][] = [
    ['HOME', '/work/home'],
    ['HTTPS_PROXY', proxyUrl],
    ['https_proxy', proxyUrl],
    ['HTTP_PROXY', proxyUrl],
    ['http_proxy', proxyUrl],
    ['NO_PROXY', ''],
    ['CVC_PROXY_HOST', s.proxy.host],
    ['CVC_PROXY_PORT', String(s.proxy.port)],
    ['CVC_TIMEOUT_SEC', String(Math.max(30, Math.floor(l.timeoutMs / 1000) - 15))],
  ];
  return [
    'run',
    '--rm',
    '-i',
    '--name', s.name,
    `--runtime=${s.runtime}`,
    '--network', s.network,
    '--user', SANDBOX_USER,
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges=true',
    '--read-only',
    '--tmpfs', `/work:rw,nosuid,nodev,size=${l.workTmpfsMb}m,mode=1777`,
    '--tmpfs', `/tmp:rw,nosuid,nodev,noexec,size=${l.tmpTmpfsMb}m,mode=1777`,
    '--cpus', String(l.cpus),
    '--memory', `${l.memoryMb}m`,
    '--memory-swap', `${l.memoryMb}m`,
    '--pids-limit', String(l.pids),
    '--ulimit', `nofile=${l.nofile}:${l.nofile}`,
    '--ulimit', 'core=0:0',
    '--ipc', 'private',
    '--log-driver', 'none',
    '--init',
    '--pull', 'never',
    '--workdir', '/work',
    ...env.flatMap(([k, v]) => ['--env', `${k}=${v}`]),
    s.image,
  ];
}

export interface DockerResolverSandboxOptions {
  image?: string;
  network?: string;
  proxy?: { host: string; port: number };
  /** 'auto' (default): runsc when `docker info` lists it, else runc. */
  runtime?: 'auto' | SandboxRuntime;
  /** Refuse to run without gVisor (production setting once runsc is installed). Default false. */
  requireGvisor?: boolean;
  limits?: Partial<SandboxLimits>;
  inputCaps?: InputCaps;
  outputCaps?: OutputCaps;
  /** docker CLI; default 'docker'. */
  dockerBin?: string;
  process?: CappedProcessRunner;
  /** Env for the docker CLI (daemon address only). Default: dockerClientEnv(process.env). */
  dockerEnv?: Record<string, string>;
  /**
   * Development only: a PEM CA the resolvers inside must trust, for a TLS-intercepting upstream proxy. Sent with the
   * inputs; never set in production.
   */
  extraCaPem?: string;
  /** Random per-run suffixes (tests inject a fixed one). */
  random?: () => string;
}

/** `docker network inspect` format: internal flag, inhibit_ipv4 option, IPv6 flag. */
export const NETWORK_CHECK_FORMAT = '{{.Internal}} {{index .Options "com.docker.network.bridge.inhibit_ipv4"}} {{.EnableIPv6}}';

/**
 * The sandbox network must be --internal (no route out) AND have inhibit_ipv4 (no host address on the bridge: a plain
 * internal network still reaches host services on its gateway IP) AND no IPv6. Anything else: refuse to run.
 */
export function isLockedDownNetwork(inspect: string): boolean {
  return inspect.trim() === 'true true false';
}

/** Docker exit codes for "the container never ran" (daemon error, entrypoint not executable / missing). */
const DOCKER_FAILED = new Set([125, 126, 127]);

export class DockerResolverSandbox implements ResolverSandbox {
  readonly key = 'docker';
  private runtimeChoice: Promise<SandboxRuntime | null> | null = null;
  private readonly runner: CappedProcessRunner;
  private readonly limits: SandboxLimits;
  private readonly docker: string;
  private readonly env: Record<string, string>;
  private readonly random: () => string;

  constructor(private readonly o: DockerResolverSandboxOptions = {}) {
    this.runner = o.process ?? new NodeCappedProcessRunner();
    this.limits = { ...DEFAULT_LIMITS, ...o.limits };
    this.docker = o.dockerBin ?? 'docker';
    this.env = o.dockerEnv ?? dockerClientEnv();
    this.random = o.random ?? (() => randomBytes(12).toString('hex'));
  }

  private async docker1(args: string[], timeoutMs = 30_000) {
    return this.runner.run({ bin: this.docker, args, timeoutMs, maxStdoutBytes: 64 * 1024, env: this.env });
  }

  /** Which runtime to use, or null when the sandbox cannot run (no daemon, no image, no network, gVisor required). */
  private chooseRuntime(): Promise<SandboxRuntime | null> {
    this.runtimeChoice ??= (async () => {
      const info = await this.docker1(['info', '--format', '{{json .Runtimes}}']);
      if (info.exitCode !== 0) return null;
      const hasRunsc = /"runsc"/.test(info.stdout);
      const want = this.o.runtime ?? 'auto';
      if (this.o.requireGvisor && !hasRunsc) return null;
      if (want === 'runsc' && !hasRunsc) return null;
      return want === 'runc' ? 'runc' : hasRunsc ? 'runsc' : 'runc';
    })();
    return this.runtimeChoice;
  }

  async available(): Promise<{ ok: true; runtime: SandboxRuntime } | { ok: false; detail: string }> {
    const runtime = await this.chooseRuntime();
    if (!runtime) {
      this.runtimeChoice = null; // retry on the next call: the daemon may come up
      return { ok: false, detail: this.o.requireGvisor || this.o.runtime === 'runsc' ? 'the Docker daemon is unreachable or has no gVisor (runsc) runtime' : 'the Docker daemon is unreachable' };
    }
    const image = this.o.image ?? RESOLVER_SANDBOX_IMAGE;
    if ((await this.docker1(['image', 'inspect', '--format', '{{.Id}}', image])).exitCode !== 0) return { ok: false, detail: `the resolver image ${image} is not present (build deploy/resolver-sandbox)` };
    const network = this.o.network ?? RESOLVER_SANDBOX_NETWORK;
    const net = await this.docker1(['network', 'inspect', '--format', NETWORK_CHECK_FORMAT, network]);
    if (net.exitCode !== 0 || !isLockedDownNetwork(net.stdout)) return { ok: false, detail: `the network ${network} is missing, not internal, or gives the host an address (run deploy/resolver-sandbox/network.sh up)` };
    return { ok: true, runtime };
  }

  async resolve(ctx: TenantContext, unit: ResolutionUnit, files: readonly DependencyFile[]): Promise<UnitOutcome> {
    const fail = (reason: Extract<UnitOutcome, { status: 'failed' }>['reason'], detail: string): UnitOutcome => ({ unit, status: 'failed', reason, detail });
    const inputs = selectInputs(unit, files, this.o.inputCaps);
    if (!inputs.ok) return fail('input-too-large', inputs.detail);
    const avail = await this.available();
    if (!avail.ok) return fail('sandbox-unavailable', avail.detail);

    const name = `cvc-resolve-${this.random()}`;
    const nonce = this.random();
    const payload = JSON.stringify({
      format: RESULT_FORMAT,
      nonce,
      tool: unit.tool,
      root: unit.root,
      manifest: unit.manifest,
      files: inputs.files,
      ...(this.o.extraCaPem ? { caPem: this.o.extraCaPem } : {}),
    });
    const args = dockerRunArgs({
      name,
      image: this.o.image ?? RESOLVER_SANDBOX_IMAGE,
      network: this.o.network ?? RESOLVER_SANDBOX_NETWORK,
      runtime: avail.runtime,
      proxy: this.o.proxy ?? RESOLVER_EGRESS_PROXY,
      limits: this.limits,
    });
    const started = Date.now();
    const res = await this.runner.run({
      bin: this.docker,
      args,
      stdin: payload,
      timeoutMs: this.limits.timeoutMs,
      maxStdoutBytes: this.limits.maxOutputBytes,
      env: this.env,
      onAbort: async () => {
        await this.docker1(['kill', name]).catch(() => undefined);
      },
    });
    // --rm removes a container that exited; make sure an aborted one is gone too (no-op when already removed).
    if (res.timedOut || res.stdoutTruncated) await this.docker1(['rm', '-f', name]).catch(() => undefined);
    const log = ctx.logger.child({ component: 'resolver-sandbox', tool: unit.tool, runtime: avail.runtime });
    const fields = { durationMs: Date.now() - started, exitCode: res.exitCode, stdoutBytes: res.stdout.length, stderrBytes: res.stderrBytes };
    if (res.timedOut) {
      log.warn('resolver sandbox timed out', fields);
      return fail('timeout', `the resolver did not finish within ${Math.round(this.limits.timeoutMs / 1000)} s`);
    }
    if (res.stdoutTruncated) {
      log.warn('resolver sandbox output over the cap', fields);
      return fail('output-too-large', `the sandbox printed more than ${this.limits.maxOutputBytes} bytes`);
    }
    if (res.exitCode !== null && DOCKER_FAILED.has(res.exitCode)) {
      log.warn('resolver sandbox did not start', fields);
      return fail('sandbox-unavailable', `docker run failed (exit ${res.exitCode})`);
    }
    if (res.exitCode === 137 || res.exitCode === null) {
      log.warn('resolver sandbox killed', fields);
      return fail('resource-limit', 'the sandbox was killed (memory, process or disk limit)');
    }
    const parsed = parseSandboxOutput(res.stdout, nonce, unit, this.o.outputCaps);
    if (!parsed.ok) {
      log.warn('resolver sandbox gave no usable result', { ...fields, reason: parsed.reason });
      return fail(parsed.reason, parsed.detail);
    }
    log.info('resolver sandbox resolved', { ...fields, packages: parsed.packages.length });
    return { unit, status: 'resolved', label: 'resolved', tool: parsed.tool, packages: parsed.packages, notes: parsed.notes };
  }
}
