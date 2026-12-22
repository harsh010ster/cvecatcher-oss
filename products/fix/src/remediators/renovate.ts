/**
 * Renovate-based remediators. Each run is one `renovate <repo>` invocation through a CommandRunner,
 * configured entirely through RENOVATE_CONFIG (no files written) so a run is reproducible from its input.
 */
import {
  canonicalJson,
  type CommandRunner,
  type GitProviderKey,
  type Logger,
  type RemediationOutcome,
  type RemediationRef,
  type RemediationRequest,
  type Remediator,
  type RemediatorKey,
  type SecretStore,
} from '@cvecatcher/contracts';
import {
  buildBaseImageConfig,
  buildPackageConfig,
  ECOSYSTEM_MANAGERS,
  imageNameVariants,
  RENOVATE_VERSION,
  remediationChange,
  type RenovateConfig,
  type RenovateRunOptions,
} from './renovate-config.js';
import { defaultTokenSecret, hostBase, isPrHost, providerOf, renovatePlatform, type HostAccess, type HostAccessResolver, type PrHostKey } from './hosts.js';
import { fatalMessage, findPullRequest, noPendingUpgrade, parseRenovateLog, repositoryResult, RenovateRunError, webBaseFromEndpoint } from './renovate-log.js';

/** Thrown when the tenant has no GitHub token in the SecretStore. Not retryable until configured. */
export class MissingSecretError extends Error {
  constructor(readonly secretName: string) {
    super(`secret "${secretName}" is not configured for this tenant`);
    this.name = 'MissingSecretError';
  }
}

/** Thrown when the installed Renovate is not the pinned version. */
export class RenovateVersionMismatchError extends Error {
  constructor(readonly expected: string, readonly actual: string) {
    super(`renovate ${expected} required, found ${actual || '(unknown)'}`);
    this.name = 'RenovateVersionMismatchError';
  }
}

export interface RenovateRemediatorOptions extends RenovateRunOptions {
  runner: CommandRunner;
  secrets: SecretStore;
  /** SecretStore name of the token. Default "github.token" on GitHub, "<provider>.token" elsewhere (WP-103; unused when `access` is set). */
  tokenSecretName?: string;
  /**
   * The Git host this remediator opens PRs on. Default: the request's Target.provider (absent = 'github').
   * Set it only for a deployment that serves one host; per-target is what the hosted worker needs.
   */
  provider?: GitProviderKey;
  /** Self-managed base URL (https://gitlab.example.com). Default: HostAccess.host, else Target.host. GitHub: web base for links only (API: `endpoint`). */
  host?: string;
  /**
   * Credentials for non-GitHub hosts (the target's GitConnection). Absent: the token is read from the
   * SecretStore as "<provider>.token" (e.g. "gitlab.token"). GitHub always uses `tokenSecretName`.
   */
  access?: HostAccessResolver;
  /** Renovate binary on PATH. Default "renovate". */
  bin?: string;
  /** Pinned version; the run fails if `renovate --version` differs. Default RENOVATE_VERSION. */
  version?: string;
  /** Per-run timeout. Default 15 minutes. */
  timeoutMs?: number;
  /** Working directory for the run (Renovate's baseDir lives under it). */
  cwd?: string;
  /** Additional non-secret environment (e.g. HOME, RENOVATE_BASE_DIR). Never pass tokens here. */
  env?: Record<string, string>;
}

const DEFAULT_TOKEN_SECRET = 'github.token';
const DEFAULT_TIMEOUT_MS = 15 * 60_000;

/** Removes every occurrence of the secret from a string (used before anything reaches an error/log). */
function redact(s: string, secret: string): string {
  return secret ? s.split(secret).join('[REDACTED]') : s;
}

abstract class RenovateRemediatorBase implements Remediator {
  abstract readonly key: RemediatorKey;
  protected readonly opts: Required<Pick<RenovateRemediatorOptions, 'bin' | 'version' | 'timeoutMs' | 'tokenSecretName'>> & RenovateRemediatorOptions;

  /** The caller's own tokenSecretName (undefined = default per host). */
  private readonly explicitTokenSecret: string | undefined;

  constructor(opts: RenovateRemediatorOptions) {
    this.explicitTokenSecret = opts.tokenSecretName;
    this.opts = {
      ...opts,
      bin: opts.bin ?? 'renovate',
      version: opts.version ?? RENOVATE_VERSION,
      timeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      tokenSecretName: opts.tokenSecretName ?? DEFAULT_TOKEN_SECRET,
    };
  }

  abstract supports(req: RemediationRequest): boolean;
  /** Pure: the full Renovate config for this request. */
  abstract buildConfig(req: RemediationRequest): RenovateConfig;
  /** Dependency names Renovate may report for this upgrade (used to match the branch summary). */
  protected abstract depNames(req: RemediationRequest): string[];
  /** The exact version Renovate must propose (the parent's for a parent bump). */
  protected targetVersion(req: RemediationRequest): string {
    return req.fix.targetVersion;
  }

  /** The Git host of a request (option override, else the target's). */
  protected providerFor(req: RemediationRequest): GitProviderKey {
    return providerOf(req.target, this.opts.provider);
  }

  /** False for hosts without pull requests ('generic'). Subclasses AND this into supports(). */
  protected onPrHost(req: RemediationRequest): boolean {
    return isPrHost(this.providerFor(req));
  }

  /** Everything that differs per host for one run: credential env, config, and how the log names the repo and links PRs. */
  private async plan(req: RemediationRequest, provider: PrHostKey): Promise<{
    secret: string; env: Record<string, string>; config: RenovateConfig; repo: string; urlRepo: string; webBaseUrl: string;
  }> {
    if (provider === 'github') {
      const token = await this.opts.secrets.get(req.ctx.tenantId, this.opts.tokenSecretName);
      if (!token) throw new MissingSecretError(this.opts.tokenSecretName);
      const webBaseUrl = this.opts.host ? hostBase('github', this.opts.host) : webBaseFromEndpoint(this.opts.endpoint);
      return { secret: token, env: { RENOVATE_TOKEN: token }, config: this.buildConfig(req), repo: req.target.ref, urlRepo: req.target.ref, webBaseUrl };
    }
    let access: HostAccess;
    if (this.opts.access) access = await this.opts.access(req, provider);
    else {
      const name = this.explicitTokenSecret ?? defaultTokenSecret(provider);
      const token = await this.opts.secrets.get(req.ctx.tenantId, name);
      if (!token) throw new MissingSecretError(name);
      access = { token };
    }
    if (!access.token) throw new MissingSecretError(`${provider} connection`);
    const host = access.host || this.opts.host || req.target.host || undefined;
    const plat = hostPlatform(provider, host, req.target.ref, this.opts.endpoint);
    // Renovate names an Azure DevOps repo "project/repo"; config, argv and log matching use that name.
    const built = this.buildConfig({ ...req, target: { ...req.target, ref: plat.repository } });
    const config: RenovateConfig = {
      ...built, platform: plat.platform, endpoint: plat.endpoint, ...(access.username ? { username: access.username } : {}),
    };
    // Bitbucket app passwords: username in config, password as RENOVATE_PASSWORD (never RENOVATE_TOKEN).
    const env: Record<string, string> = access.username ? { RENOVATE_PASSWORD: access.token } : { RENOVATE_TOKEN: access.token };
    return { secret: access.token, env, config, repo: plat.repository, urlRepo: plat.urlRepo, webBaseUrl: hostBase(provider, host) };
  }

  async propose(req: RemediationRequest): Promise<RemediationOutcome> {
    if (!this.supports(req)) throw new Error(`${this.key}: request not supported for this finding`);
    const log: Logger = req.ctx.logger.child({ finding_id: req.finding.id, remediator: this.key });
    const provider = this.providerFor(req);
    if (!isPrHost(provider)) throw new Error(`${this.key}: ${provider} repositories cannot receive pull requests`);
    const run = await this.plan(req, provider);
    const token = run.secret;

    await this.assertVersion();

    log.info('renovate run starting', {
      repo: req.target.ref, target_version: this.targetVersion(req), renovate_version: this.opts.version, ...(provider === 'github' ? {} : { provider }),
    });
    const res = await this.opts.runner.run({
      bin: this.opts.bin,
      args: [run.repo],
      ...(this.opts.cwd ? { cwd: this.opts.cwd } : {}),
      env: {
        ...(this.opts.env ?? {}),
        LOG_FORMAT: 'json',
        LOG_LEVEL: 'debug',
        RENOVATE_CONFIG: canonicalJson(run.config),
        ...run.env,
      },
      timeoutMs: this.opts.timeoutMs,
    });

    const lines = parseRenovateLog(redact(res.stdout, token));
    const expectation = {
      repo: run.repo,
      depNames: this.depNames(req),
      targetVersion: this.targetVersion(req),
      webBaseUrl: run.webBaseUrl,
      ...(provider === 'github' ? {} : { provider, urlRepo: run.urlRepo }),
    };
    if (res.exitCode !== 0) {
      const fatal = fatalMessage(lines);
      // Renovate exits 1 whenever it logged any error, even after creating the PR (real run: "Unsupported node
      // environment detected" on Node 25). A PR that Renovate reports with result "done" is kept, not discarded.
      if (repositoryResult(lines, run.repo) === 'done') {
        try {
          const pr = findPullRequest(lines, expectation);
          log.warn('renovate exited non-zero but created the pull request', { exit_code: res.exitCode, pr: pr.number, ...(fatal ? { error: fatal } : {}) });
          return this.prRef(pr, provider);
        } catch {
          // no usable PR: fall through to the failure below
        }
      }
      log.error('renovate run failed', { exit_code: res.exitCode, ...(fatal ? { fatal } : {}) });
      throw new RenovateRunError(`renovate exited with code ${res.exitCode}${fatal ? `: ${fatal}` : ''}`, {
        exitCode: res.exitCode,
        ...(fatal ? { fatal } : {}),
      });
    }

    let pr;
    try {
      pr = findPullRequest(lines, expectation);
    } catch (err) {
      if (noPendingUpgrade(lines, { repo: run.repo, depNames: this.depNames(req) })) {
        log.info('renovate found nothing to upgrade; target already fixed');
        return { kind: 'noop', reason: `${req.target.ref} already has no pending upgrade for ${this.depNames(req).join(', ')}` };
      }
      log.warn('renovate produced no usable pull request', { reason: err instanceof Error ? err.message : 'unknown' });
      throw err;
    }
    log.info('renovate pull request ready', { pr: pr.number, via: pr.via });
    return this.prRef(pr, provider);
  }

  private prRef(pr: { number: number; url: string; branch?: string }, provider: PrHostKey): RemediationRef {
    return {
      kind: 'pr',
      provider,
      id: String(pr.number),
      url: pr.url,
      ...(pr.branch ? { branch: pr.branch } : {}),
      // Renovate only edits versions; no AI-written code is ever part of these PRs.
      aiAuthored: false,
      remediator: this.key,
    };
  }

  private async assertVersion(): Promise<void> {
    const res = await this.opts.runner.run({ bin: this.opts.bin, args: ['--version'], timeoutMs: 60_000, ...(this.opts.env ? { env: this.opts.env } : {}) });
    const actual = res.stdout.trim().split('\n').pop()?.trim() ?? '';
    if (res.exitCode !== 0 || actual !== this.opts.version) throw new RenovateVersionMismatchError(this.opts.version, actual);
  }
}

/**
 * Renovate settings for a non-GitHub host. An explicit `endpoint` option wins over the derived one. Azure DevOps refs
 * are "org/project/repo"; a two-part ref is taken as Renovate's own "project/repo" name with the organisation from the
 * endpoint (how apps/worker's pre-WP-103 HostRenovateRemediator wrapper calls this class).
 */
function hostPlatform(provider: Exclude<PrHostKey, 'github'>, host: string | undefined, ref: string, endpoint: string | undefined) {
  if (provider === 'azure-devops' && ref.split('/').length === 2 && endpoint) {
    const org = decodeURIComponent(new URL(endpoint).pathname.split('/').filter(Boolean).pop() ?? '');
    if (!org) throw new Error(`azure-devops: endpoint ${endpoint} names no organisation`);
    return { platform: 'azure' as const, endpoint, repository: ref, urlRepo: `${org}/${ref}` };
  }
  const plat = renovatePlatform(provider, host, ref);
  return { ...plat, endpoint: endpoint ?? plat.endpoint, urlRepo: ref };
}

function hasFix(req: RemediationRequest): boolean {
  return !!req.fix.targetVersion && req.fix.targetVersion !== req.fix.currentVersion;
}

/** Renovate managers that can rename a dependency (replacementName); others would silently change nothing. */
const REPLACEMENT_MANIFEST = /(^|\/)pom\.xml$/;

/**
 * Upgrades one dependency to an exact version: a direct dependency to fix.targetVersion; for a transitive package,
 * the direct dependency that pulls it in (fix.parent, WP-40); for a BOM-managed one, the BOM; for a relocated
 * artifact, the new coordinates.
 */
export class RenovateRemediator extends RenovateRemediatorBase {
  readonly key = 'renovate' as const;

  supports(req: RemediationRequest): boolean {
    const a = req.finding.asset;
    if (!this.onPrHost(req)) return false;
    if (!(req.target.kind === 'repo' && a.kind === 'package' && !!a.ecosystem && a.ecosystem !== 'oci' && ECOSYSTEM_MANAGERS[a.ecosystem] !== undefined)) return false;
    const change = remediationChange(req);
    switch (change.kind) {
      case 'upgrade':
        // A transitive package without a parent needs lockfile surgery Renovate cannot target precisely.
        return a.location.direct && hasFix(req);
      case 'parent':
        return !!change.version && change.version !== change.from;
      case 'replacement':
        return !!change.version && REPLACEMENT_MANIFEST.test(a.location.manifestPath ?? '');
    }
  }

  buildConfig(req: RemediationRequest): RenovateConfig {
    return buildPackageConfig(req, this.opts);
  }

  protected depNames(req: RemediationRequest): string[] {
    const change = remediationChange(req);
    return change.kind === 'replacement' ? [change.name, change.replacementName] : [change.name];
  }

  protected override targetVersion(req: RemediationRequest): string {
    return remediationChange(req).version;
  }
}

/** Bumps the Dockerfile FROM image (and only it) to exactly fix.targetVersion (an image tag). */
export class BaseImageBumpRemediator extends RenovateRemediatorBase {
  readonly key = 'base-image-bump' as const;

  supports(req: RemediationRequest): boolean {
    const a = req.finding.asset;
    // TODO(WP-16): image targets (Target.kind === 'image') do not carry the source repo; needs a contract field.
    return this.onPrHost(req) && req.target.kind === 'repo' && (a.ecosystem === 'oci' || a.kind === 'image') && hasFix(req);
  }

  buildConfig(req: RemediationRequest): RenovateConfig {
    return buildBaseImageConfig(req, this.opts);
  }

  protected depNames(req: RemediationRequest): string[] {
    return imageNameVariants(req.finding.asset.name);
  }
}
