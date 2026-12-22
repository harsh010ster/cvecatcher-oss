/**
 * WP-131 integration tests: the real image, network and egress proxy (deploy/resolver-sandbox). They need Docker, the
 * built image and `network.sh up`, so they run only with CVC_RESOLVER_SANDBOX_IT=1 and skip cleanly otherwise (CI has
 * no Docker; turbo strips the variable, so `pnpm test` always skips them). Run:
 *   CVC_RESOLVER_SANDBOX_IT=1 [CVC_RESOLVER_SANDBOX_CA=/path/ca.pem] pnpm --filter @cvecatcher/resolver-sandbox exec vitest run test/docker.integration.test.ts
 * CVC_RESOLVER_SANDBOX_CA: development only, for a TLS-intercepting upstream proxy.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { JsonLogger } from '@cvecatcher/platform-core';
import type { TenantContext, TenantId } from '@cvecatcher/contracts';
import { describe, expect, it } from 'vitest';
import { DockerResolverSandbox, NodeCappedProcessRunner, type CappedRunRequest, type DependencyFile, type ResolutionUnit, type UnitOutcome } from '../src/index.js';

const enabled = process.env.CVC_RESOLVER_SANDBOX_IT === '1';
const caPath = process.env.CVC_RESOLVER_SANDBOX_CA;
const fixture = (name: string) => readFileSync(new URL(`./fixtures/malicious/${name}`, import.meta.url), 'utf8');

const ctx: TenantContext = { tenantId: 't1' as TenantId, region: 'eu', logger: new JsonLogger({ test: 'resolver-sandbox-it' }, undefined, () => undefined) } as TenantContext;

/** Records every docker run's raw stdout (the probes report there) on top of the real capped runner. */
class RecordingRunner extends NodeCappedProcessRunner {
  readonly stdouts: string[] = [];
  override async run(req: CappedRunRequest) {
    const res = await super.run(req);
    if (req.args[0] === 'run') this.stdouts.push(res.stdout);
    return res;
  }
}

function sandbox(limits: ConstructorParameters<typeof DockerResolverSandbox>[0] = {}) {
  const runner = new RecordingRunner();
  const sb = new DockerResolverSandbox({ process: runner, ...(caPath ? { extraCaPem: readFileSync(caPath, 'utf8') } : {}), ...limits });
  return { sb, runner };
}

function probes(stdout: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of stdout.matchAll(/^PROBE ([\w.-]+)=(.*)$/gm)) out[m[1] ?? ''] = m[2] ?? '';
  return out;
}

function leftoverContainers(): string {
  return execFileSync('docker', ['ps', '-a', '--filter', 'name=cvc-resolve-', '--format', '{{.Names}}']).toString().trim();
}

const resolved = (o: UnitOutcome) => {
  if (o.status !== 'resolved') throw new Error(`expected resolved, got ${o.reason}: ${o.detail}`);
  return o;
};

describe.skipIf(!enabled)('resolver sandbox (Docker)', () => {
  process.env.CVC_CANARY_TOKEN = 'cvc-canary-secret'; // a worker secret the sandbox must never see

  it('pip: resolves a requirements file with ranges, with the transitive graph', async () => {
    const { sb } = sandbox();
    const unit: ResolutionUnit = { tool: 'pip', root: 'svc', manifest: 'svc/requirements.txt' };
    const files: DependencyFile[] = [{ path: 'svc/requirements.txt', content: 'requests==2.32.3\nflask>=3.0,<3.1\n' }];
    const o = resolved(await sb.resolve(ctx, unit, files));
    const byName = new Map(o.packages.map((p) => [p.name, p]));
    expect(byName.get('requests')).toMatchObject({ version: '2.32.3', direct: true, manifestPath: 'svc/requirements.txt' });
    expect(byName.get('flask')?.version).toMatch(/^3\.0\./);
    expect(byName.get('urllib3')).toMatchObject({ direct: false });
    expect(byName.get('urllib3')?.introducedBy?.[0]).toEqual(['requests@2.32.3']);
    expect(byName.get('werkzeug')?.direct).toBe(false);
    expect(o.tool).toMatch(/^uv \d/);
    expect(leftoverContainers()).toBe('');
  }, 300_000);

  it('maven: dependency:tree of a reactor', async () => {
    const { sb } = sandbox();
    const pom = `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>app</artifactId><version>1</version>
<dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.10.0</version></dependency>
<dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency></dependencies></project>`;
    const o = resolved(await sb.resolve(ctx, { tool: 'maven', root: '', manifest: 'pom.xml' }, [{ path: 'pom.xml', content: pom }]));
    const byName = new Map(o.packages.map((p) => [p.name, p]));
    expect(byName.get('org.apache.commons:commons-text')).toMatchObject({ version: '1.10.0', direct: true, scope: 'runtime' });
    expect(byName.get('org.apache.commons:commons-lang3')).toMatchObject({ direct: false, introducedBy: [['org.apache.commons:commons-text@1.10.0']] });
    expect(byName.get('junit:junit')).toMatchObject({ scope: 'development', configurations: ['test'] });
    expect(byName.get('org.hamcrest:hamcrest-core')?.scope).toBe('development');
  }, 300_000);

  it('gradle: per-configuration graph through the init script', async () => {
    const { sb } = sandbox();
    const files: DependencyFile[] = [
      { path: 'settings.gradle', content: "rootProject.name = 'demo'\ninclude 'lib'\n" },
      { path: 'build.gradle', content: '' },
      { path: 'lib/build.gradle', content: "plugins { id 'java-library' }\nrepositories { mavenCentral() }\ndependencies { implementation 'com.google.guava:guava:32.1.3-jre'\n testImplementation 'junit:junit:4.13.2' }\n" },
    ];
    const o = resolved(await sb.resolve(ctx, { tool: 'gradle', root: '', manifest: 'settings.gradle' }, files));
    const byName = new Map(o.packages.map((p) => [p.name, p]));
    expect(byName.get('com.google.guava:guava')).toMatchObject({ version: '32.1.3-jre', direct: true, scope: 'runtime', manifestPath: 'lib/build.gradle' });
    expect(byName.get('com.google.guava:guava')?.configurations).toContain('runtimeClasspath');
    expect(byName.get('com.google.guava:failureaccess')).toMatchObject({ direct: false, scope: 'runtime' });
    expect(byName.get('junit:junit')?.scope).toBe('development');
  }, 600_000);

  const malicious = (mode: string) => [{ path: 'setup.py', content: fixture('probe_setup.py').replace('__MODE__', mode) }];
  const setupUnit: ResolutionUnit = { tool: 'pip', root: '', manifest: 'setup.py' };

  it('malicious setup.py: no env, no metadata, no other hosts, no host network, read-only root; fails closed as a gap', async () => {
    const { sb, runner } = sandbox();
    const o = await sb.resolve(ctx, setupUnit, malicious('base'));
    const p = probes(runner.stdouts.join('\n'));
    expect(p.done).toBe('base'); // the hostile code did run
    expect(p.env).toBe('clean');
    expect(p.env_keys).not.toMatch(/TOKEN|SECRET|PASSWORD|DATABASE|AWS|GITHUB/);
    expect(p).toMatchObject({ metadata_direct: 'blocked', metadata_proxy: 'blocked', other_host_direct: 'blocked', other_host_proxy: 'blocked', setuid: 'blocked' });
    for (const [k, v] of Object.entries(p)) if (k.startsWith('host_')) expect(v, k).toBe('blocked');
    for (const [k, v] of Object.entries(p)) if (k.startsWith('write_')) expect(v, k).toBe('blocked');
    expect(o).toMatchObject({ status: 'failed', reason: 'resolver-failed' });
    expect(leftoverContainers()).toBe('');
  }, 300_000);

  it('malicious setup.py: a fork bomb hits the pids limit', async () => {
    const { sb, runner } = sandbox({ limits: { pids: 256, timeoutMs: 120_000 } });
    const o = await sb.resolve(ctx, setupUnit, malicious('forkbomb'));
    const forks = Number(probes(runner.stdouts.join('\n')).forks ?? '0');
    expect(forks).toBeLessThan(256);
    expect(o.status).toBe('failed');
    expect(leftoverContainers()).toBe('');
  }, 300_000);

  it('malicious setup.py: printing 1 GB is cut at the output cap and reported, not buffered', async () => {
    const { sb } = sandbox({ limits: { maxOutputBytes: 4 * 1024 * 1024 } });
    const before = process.memoryUsage().rss;
    const o = await sb.resolve(ctx, setupUnit, malicious('flood'));
    expect(o).toMatchObject({ status: 'failed', reason: 'output-too-large' });
    expect(process.memoryUsage().rss - before).toBeLessThan(200 * 1024 * 1024);
    expect(leftoverContainers()).toBe('');
  }, 300_000);

  it('malicious setup.py: allocating 16 GB hits the memory limit', async () => {
    const { sb } = sandbox({ limits: { memoryMb: 512 } });
    const o = await sb.resolve(ctx, setupUnit, malicious('memory'));
    expect(o.status).toBe('failed');
    if (o.status === 'failed') expect(['resource-limit', 'resolver-failed']).toContain(o.reason);
    expect(leftoverContainers()).toBe('');
  }, 300_000);

  it('malicious build.gradle: no env, no metadata, no other hosts, read-only root; fails closed', async () => {
    const { sb, runner } = sandbox();
    const files = [
      { path: 'settings.gradle', content: "rootProject.name = 'evil'\n" },
      { path: 'build.gradle', content: fixture('probe_build.gradle') },
    ];
    const o = await sb.resolve(ctx, { tool: 'gradle', root: '', manifest: 'settings.gradle' }, files);
    const p = probes(runner.stdouts.join('\n'));
    expect(p.gradle_done).toBe('yes');
    expect(p).toMatchObject({ gradle_env: 'clean', gradle_metadata: 'blocked', gradle_other_host: 'blocked', gradle_write_opt: 'blocked' });
    expect(o.status).toBe('failed');
    expect(leftoverContainers()).toBe('');
  }, 600_000);

  it('a timeout kills and removes the container', async () => {
    const { sb } = sandbox({ limits: { timeoutMs: 15_000 } });
    const o = await sb.resolve(ctx, setupUnit, [{ path: 'setup.py', content: 'import time\ntime.sleep(600)\n' }]);
    expect(o).toMatchObject({ status: 'failed', reason: 'timeout' });
    expect(leftoverContainers()).toBe('');
  }, 120_000);
});
