import { describe, expect, it } from 'vitest';
import { canonicalJson, type RemediationRequest } from '@cvecatcher/contracts';
import {
  ADV_LODASH,
  InMemorySecretStore,
  RecordingLogger,
  sampleAsset,
  sampleFinding,
  sampleFix,
  sampleTarget,
  T,
  tenantContext,
} from '@cvecatcher/contracts/fakes';
import {
  buildPackageConfig,
  MissingSecretError,
  parseFindingMarker,
  RENOVATE_VERSION,
  RenovateRemediator,
  RenovateRunError,
  RenovateVersionMismatchError,
  renderPrBody,
} from '../../src/remediators/index.js';
import { fixture, RecordingRunner, VERSION_OK } from './helpers.js';

const TOKEN = 'ghs_SECRETTOKEN123';

async function secrets(token: string | null = TOKEN) {
  const s = new InMemorySecretStore();
  if (token) await s.put(T, 'github.token', token);
  return s;
}

function request(over: Partial<RemediationRequest> = {}): RemediationRequest {
  const finding = sampleFinding();
  const fix = sampleFix();
  return {
    ctx: tenantContext(),
    finding,
    target: sampleTarget(),
    fix,
    context: renderPrBody(finding, fix, ADV_LODASH),
    ...over,
  };
}

describe('RenovateRemediator', () => {
  it('pins the Renovate version', () => expect(RENOVATE_VERSION).toMatch(/^\d+\.\d+\.\d+$/));

  it('opens a PR via renovate and parses the PR from JSON logs', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('pr-created.jsonl') } });
    const r = new RenovateRemediator({ runner, secrets: await secrets() });
    const ref = await r.propose(request());
    expect(ref).toEqual({
      kind: 'pr',
      provider: 'github',
      id: '412',
      url: 'https://github.com/acme/payments/pull/412',
      branch: 'cvecatcher/lodash-4.17.21',
      aiAuthored: false,
      remediator: 'renovate',
    });
    expect(runner.inner.calls).toEqual(['renovate --version', 'renovate acme/payments']);
  });

  it('passes token, json logging and the generated config through env only', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('pr-created.jsonl') } });
    await new RenovateRemediator({ runner, secrets: await secrets() }).propose(request());
    const main = runner.cmds[1]!;
    expect(main.args).toEqual(['acme/payments']);
    expect(main.env?.['RENOVATE_TOKEN']).toBe(TOKEN);
    expect(main.env?.['LOG_FORMAT']).toBe('json');
    // token never appears in args or config
    expect(main.args.join(' ')).not.toContain(TOKEN);
    expect(main.env?.['RENOVATE_CONFIG']).not.toContain(TOKEN);
    // version probe gets no token
    expect(JSON.stringify(runner.cmds[0])).not.toContain(TOKEN);
  });

  it('generates a config that upgrades only this package to exactly the target version', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('pr-created.jsonl') } });
    const req = request();
    await new RenovateRemediator({ runner, secrets: await secrets() }).propose(req);
    const cfg = runner.config();
    expect(cfg).toMatchObject({
      platform: 'github',
      repositories: ['acme/payments'],
      onboarding: false,
      requireConfig: 'optional',
      branchPrefix: 'cvecatcher/',
      automerge: false,
      dependencyDashboard: { enabled: false },
      enabledManagers: ['npm'],
      includePaths: ['package.json'],
    });
    const rules = cfg['packageRules'] as Record<string, unknown>[];
    expect(rules[0]).toEqual({ matchPackageNames: ['*'], enabled: false });
    expect(rules[1]).toMatchObject({ matchPackageNames: ['lodash'], enabled: true, allowedVersions: '/^4\\.17\\.21$/' });
    const notes = rules[1]!['prBodyNotes'] as string[];
    expect(notes[0]).toBe(`<!-- cvecatcher:finding=${req.finding.id} -->`);
    expect(parseFindingMarker(notes.join('\n'))).toBe(req.finding.id);
    expect(notes[1]).toContain('CVE-2021-23337');
  });

  it('builds byte-identical configs for identical input', () => {
    const a = canonicalJson(buildPackageConfig(request()));
    const b = canonicalJson(buildPackageConfig(request()));
    expect(a).toBe(b);
  });

  it('neutralises handlebars in PR context', () => {
    const cfg = buildPackageConfig(request({ context: 'evil {{env.RENOVATE_TOKEN}}' }));
    const notes = cfg.packageRules[1]!.prBodyNotes!;
    expect(notes[1]).not.toContain('{{');
    expect(notes[1]).toContain('&#123;&#123;env.RENOVATE_TOKEN&#125;&#125;');
  });

  it('maps ecosystems to Renovate managers (pypi)', () => {
    const asset = sampleAsset('requests', '2.30.0', 'pypi', { location: { targetId: 'tgt-payments', manifestPath: 'requirements.txt', direct: true } });
    const cfg = buildPackageConfig(request({ finding: sampleFinding(asset), fix: sampleFix({ currentVersion: '2.30.0', targetVersion: '2.31.0' }) }));
    expect(cfg.enabledManagers).toContain('pip_requirements');
    expect(cfg.includePaths).toEqual(['requirements.txt']);
    expect(cfg.packageRules[1]!.allowedVersions).toBe('/^2\\.31\\.0$/');
  });

  it('handles a re-run where the PR already exists (PR updated)', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('pr-updated.jsonl') } });
    const ref = asPr(await new RenovateRemediator({ runner, secrets: await secrets() }).propose(request()));
    expect(ref.id).toBe('412');
    expect(ref.branch).toBe('cvecatcher/lodash-4.17.21');
  });

  it('uses the GHES web URL for PR links', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('pr-updated.jsonl') } });
    const ref = asPr(await new RenovateRemediator({ runner, secrets: await secrets(), endpoint: 'https://ghe.acme.internal/api/v3/' }).propose(request()));
    expect(ref.url).toBe('https://ghe.acme.internal/acme/payments/pull/412');
    expect(runner.config()['endpoint']).toBe('https://ghe.acme.internal/api/v3/');
  });

  it('fails when renovate opened no PR', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('no-pr.jsonl') } });
    await expect(new RenovateRemediator({ runner, secrets: await secrets() }).propose(request())).rejects.toBeInstanceOf(RenovateRunError);
  });

  it('fails on non-zero exit without leaking the token', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { exitCode: 1, stdout: fixture('auth-failure.jsonl') } });
    const ctx = tenantContext();
    const err = await new RenovateRemediator({ runner, secrets: await secrets() }).propose(request({ ctx })).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(RenovateRunError);
    expect((err as Error).message).toContain('Authentication failure');
    expect((err as Error).message).not.toContain(TOKEN);
    const lines = (ctx.logger as RecordingLogger).lines;
    expect(lines.some((l) => l.level === 'error')).toBe(true);
    expect(JSON.stringify(lines)).not.toContain(TOKEN);
  });

  it('requires the GitHub token from the SecretStore', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK });
    await expect(new RenovateRemediator({ runner, secrets: await secrets(null) }).propose(request())).rejects.toBeInstanceOf(MissingSecretError);
    expect(runner.cmds).toHaveLength(0);
  });

  it('refuses an unpinned Renovate version', async () => {
    const runner = new RecordingRunner({ 'renovate --version': { stdout: '99.0.0\n' } });
    await expect(new RenovateRemediator({ runner, secrets: await secrets() }).propose(request())).rejects.toBeInstanceOf(RenovateVersionMismatchError);
    expect(runner.inner.calls).toEqual(['renovate --version']);
  });

  it('never logs secrets, source code or the PR context', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('pr-created.jsonl') } });
    const ctx = tenantContext();
    const req = request({ ctx });
    await new RenovateRemediator({ runner, secrets: await secrets() }).propose(req);
    const logged = JSON.stringify((ctx.logger as RecordingLogger).lines);
    expect(logged).not.toContain(TOKEN);
    expect(logged).not.toContain('Command injection');
    expect(logged).toContain(req.finding.id);
  });

  describe('supports', () => {
    const r = new RenovateRemediator({ runner: new RecordingRunner({}), secrets: new InMemorySecretStore() });
    it('direct package in a repo', () => expect(r.supports(request())).toBe(true));
    it('not image targets', () => expect(r.supports(request({ target: sampleTarget({ kind: 'image', ref: 'ghcr.io/acme/p:1' }) }))).toBe(false));
    it('not transitive deps', () => {
      const asset = sampleAsset('lodash', '4.17.20', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'package.json', direct: false } });
      expect(r.supports(request({ finding: sampleFinding(asset) }))).toBe(false);
    });
    it('not oci assets', () => {
      const asset = sampleAsset('node', '22.10.0', 'npm', { ecosystem: 'oci' });
      expect(r.supports(request({ finding: sampleFinding(asset) }))).toBe(false);
    });
    it('not when there is nothing to upgrade', () => expect(r.supports(request({ fix: sampleFix({ targetVersion: '4.17.20' }) }))).toBe(false));
    it('propose rejects unsupported requests', async () => {
      await expect(r.propose(request({ target: sampleTarget({ kind: 'image' }) }))).rejects.toThrow(/not supported/);
    });
  });
});

function asPr(o: import('@cvecatcher/contracts').RemediationOutcome): import('@cvecatcher/contracts').RemediationRef {
  if (o.kind === 'noop') throw new Error(`expected a PR, got noop: ${o.reason}`);
  return o;
}
