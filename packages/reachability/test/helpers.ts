import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Advisory, CommandRunner, Ecosystem, ReachabilityRequest } from '@cvecatcher/contracts';
import { sampleAsset, sampleFinding, tenantContext, RecordingLogger } from '@cvecatcher/contracts/fakes';

export function fixture(name: string): string {
  return readFileSync(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)), 'utf8');
}

export function advisory(id: string, aliases: string[], ecosystem: Ecosystem, packageName: string): Advisory {
  return {
    id, aliases, sources: ['osv'], summary: `${id} test advisory`, published: '2021-10-06T00:00:00Z', modified: '2024-05-20T00:00:00Z', cvss: [],
    affected: [{ ecosystem, packageName, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }], references: [],
  };
}

export const ADV_XTEXT_PARSE = advisory('CVE-2021-38561', ['GHSA-ppp9-7jff-5vj2'], 'go', 'golang.org/x/text');
export const ADV_XTEXT_ACCEPT = advisory('CVE-2022-32149', ['GHSA-69ch-w2m2-3vjp'], 'go', 'golang.org/x/text');

export function request(opts: { name: string; version: string; ecosystem: Ecosystem; adv: Advisory; checkoutPath?: string | null; purl?: string }): ReachabilityRequest & { logger: RecordingLogger } {
  const over = { location: { targetId: 'tgt-payments', manifestPath: opts.ecosystem === 'go' ? 'go.mod' : 'Cargo.lock', direct: false }, ...(opts.purl ? { purl: opts.purl } : {}) };
  const asset = sampleAsset(opts.name, opts.version, opts.ecosystem, over);
  const finding = sampleFinding(asset, opts.adv);
  const ctx = tenantContext();
  const req: ReachabilityRequest & { logger: RecordingLogger } = { ctx, finding, advisory: opts.adv, logger: ctx.logger as RecordingLogger };
  if (opts.checkoutPath !== null) req.checkoutPath = opts.checkoutPath ?? '/work/checkout';
  return req;
}

export function goRequest(adv: Advisory = ADV_XTEXT_PARSE, checkoutPath: string | null = '/work/checkout') {
  return request({ name: 'golang.org/x/text', version: 'v0.3.5', ecosystem: 'go', adv, checkoutPath });
}

/** Wraps a runner and records the full command (incl. cwd) for assertions. */
export class CapturingRunner implements CommandRunner {
  readonly cmds: Parameters<CommandRunner['run']>[0][] = [];
  constructor(private readonly inner: CommandRunner) {}
  run(cmd: Parameters<CommandRunner['run']>[0]) {
    this.cmds.push(cmd);
    return this.inner.run(cmd);
  }
}
