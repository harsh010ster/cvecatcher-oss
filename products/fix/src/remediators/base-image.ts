/**
 * Base-image remediation. A Dockerfile `FROM` bump opened through Renovate's dockerfile manager.
 *
 * Two request shapes are supported:
 *  1. repo target, `oci` asset (a FROM image read from a Dockerfile): bump that image to fix.targetVersion (a tag);
 *  2. image target built from a repo (`Target.sourceRepo`, `Target.dockerfilePath`, default "Dockerfile"): the finding
 *     is a package INSIDE the image, and `fix.parent` names the base image whose newer tag no longer ships it
 *     (the same convention as WP-40 parent bumps: parent.name = image, parent.current/targetVersion = tags).
 * Both are normalised to shape 1 against the source repository, so the run, the log parsing and the PR lookup are
 * exactly those of BaseImageBumpRemediator. WP-104: that repository's Git host is `Target.sourceProvider` /
 * `sourceHost` / `sourceConnectionId` (contracts v0.10; absent provider = GitHub), never the image target's own
 * provider fields (which describe where the image was found, not where it is built).
 *
 * Safety: the tag never leaves its variant (alpine stays alpine, -slim stays -slim, -distroless stays -distroless,
 * Debian codenames stay), never moves to a non-numeric tag ("latest"), and only Dockerfiles are edited.
 */
import type { Advisory, Finding, FixCandidate, GitProviderKey, RemediationOutcome, RemediationRequest, Target } from '@cvecatcher/contracts';
import { mdCode, renderPrBody } from './pr-body.js';
import { buildBaseImageConfig, imageNameVariants, type RenovateConfig } from './renovate-config.js';
import { BaseImageBumpRemediator } from './renovate.js';

/** Dockerfile names Renovate's dockerfile manager reads (its default managerFilePatterns). */
const DOCKERFILE_RE = /(^|\/)(Dockerfile|Containerfile)(\.[^/]+)?$|(^|\/)[^/]+\.(Dockerfile|dockerfile|Containerfile)$/;

export function isDockerfilePath(path: string): boolean {
  return DOCKERFILE_RE.test(path);
}

/** A commit-hash suffix is build metadata (dated builds such as "20230617_a144551"). */
const BUILD_SUFFIX_RE = /^[_+-]g?(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{6,40}$/;

/**
 * The variant of a tag: "v" prefix + suffix after the numeric version, with the Alpine release dropped
 * ("20.11-alpine3.19" -> "|-alpine", "v1.13.1-distroless" -> "v|-distroless"). Null for non-numeric tags.
 * Mirrors tagVariant() in @cvecatcher/ecosystems (oci), which this package does not depend on.
 */
export function baseImageTagVariant(tag: string): string | null {
  const m = /^(v?)(\d+(?:\.\d+)*)(.*)$/.exec(tag);
  if (!m) return null;
  const suffix = BUILD_SUFFIX_RE.test(m[3]!) ? '+build' : m[3]!;
  return `${m[1]!}|${suffix.replace(/alpine\d+(?:\.\d+)*/g, 'alpine')}`;
}

/** True if `to` is a numeric tag in the same variant as `from`. */
export function sameBaseImageVariant(from: string, to: string): boolean {
  const a = baseImageTagVariant(from), b = baseImageTagVariant(to);
  return a !== null && a === b;
}

export interface BaseImageChange {
  /** Image name as the FROM line may write it (familiar or fully qualified). */
  image: string;
  from: string;
  to: string;
  bump: FixCandidate['bump'];
  /** Repository that builds the image ("owner/name"). */
  repo: string;
  dockerfilePath: string;
  /** 'dockerfile-asset': a repo target's FROM image; 'image-target': an image's base image, via Target.sourceRepo. */
  via: 'dockerfile-asset' | 'image-target';
  /** The vulnerable package inside the image (image-target only). */
  package?: { name: string; version: string; fixedIn: string };
}

/** What a request asks to change, or null when this remediator cannot do it safely. Pure. */
export function baseImageChange(req: Pick<RemediationRequest, 'finding' | 'target' | 'fix'>): BaseImageChange | null {
  const { finding, target, fix } = req;
  const a = finding.asset;
  let change: BaseImageChange;
  if (target.kind === 'repo' && (a.ecosystem === 'oci' || a.kind === 'image')) {
    const dockerfilePath = a.location.manifestPath ?? 'Dockerfile';
    change = { image: a.name, from: fix.currentVersion, to: fix.targetVersion, bump: fix.bump, repo: target.ref, dockerfilePath, via: 'dockerfile-asset' };
  } else if (target.kind === 'image' && target.sourceRepo && fix.parent) {
    change = {
      image: fix.parent.name,
      from: fix.parent.currentVersion,
      to: fix.parent.targetVersion,
      bump: fix.parent.bump,
      repo: target.sourceRepo,
      dockerfilePath: target.dockerfilePath ?? 'Dockerfile',
      via: 'image-target',
      package: { name: a.name, version: a.version, fixedIn: fix.targetVersion },
    };
  } else {
    return null;
  }
  if (!change.to || change.to === change.from) return null;
  if (!isDockerfilePath(change.dockerfilePath)) return null; // values.yaml / compose / manifests: not the dockerfile manager
  if (!sameBaseImageVariant(change.from, change.to)) return null;
  if (!/^[A-Za-z0-9][A-Za-z0-9._/:-]*$/.test(change.image) || !repoNameOk(baseImageProvider(target), change.repo)) return null;
  return change;
}

/** Repository name shapes per host: GitLab nests groups, Azure DevOps is organisation/project/repo, others owner/name. */
function repoNameOk(provider: GitProviderKey, repo: string): boolean {
  const seg = '[A-Za-z0-9_.-]+';
  if (provider === 'gitlab') return new RegExp(`^${seg}(\\/${seg})+$`).test(repo);
  if (provider === 'azure-devops') return new RegExp(`^${seg}\\/[A-Za-z0-9_. -]+\\/${seg}$`).test(repo);
  return new RegExp(`^${seg}\\/${seg}$`).test(repo);
}

const NOTE_HEADING = '### Base image update';

/** Short, deterministic explanation of a base-image bump (markdown; values escaped). */
export function renderBaseImageNote(change: BaseImageChange): string {
  const rows: [string, string][] = [
    ['Base image', mdCode(change.image)],
    ['Tag', `${mdCode(change.from)} → ${mdCode(change.to)} (${change.bump}, same variant)`],
    ['Dockerfile', mdCode(change.dockerfilePath)],
  ];
  if (change.package) {
    rows.push(['Fixes', `${mdCode(change.package.name)} ${mdCode(change.package.version)} inside the image (fixed in ${mdCode(change.package.fixedIn)})`]);
  }
  return [
    `${NOTE_HEADING}: ${mdCode(change.image)} ${mdCode(change.from)} → ${mdCode(change.to)}`,
    '',
    '| | |',
    '|---|---|',
    ...rows.map(([k, v]) => `| ${k} | ${v} |`),
    '',
    `Only the ${mdCode('FROM')} tag changes. The fix takes effect once the image is rebuilt and redeployed; the next scan of the image confirms it.`,
  ].join('\n');
}

/**
 * PR body for a base-image bump: the base-image section, then the standard renderPrBody sections (advisory, triage,
 * release risk, AI labels). Pure and deterministic.
 */
export function renderBaseImagePrBody(finding: Finding, fix: FixCandidate, advisory: Advisory, change: BaseImageChange): string {
  return `${renderBaseImageNote(change)}\n\n${renderPrBody(finding, fix, advisory)}`;
}

/**
 * The repo target that builds an image: its Git host comes from the image target's `source*` fields (contracts v0.10),
 * and the image's own provider/host/connectionId are dropped. Pure.
 */
export function sourceRepoTarget(target: Target, repo: string): Target {
  const { provider: _p, host: _h, connectionId: _c, sourceProvider, sourceHost, sourceConnectionId, ...rest } = target;
  return {
    ...rest,
    kind: 'repo',
    ref: repo,
    provider: sourceProvider ?? 'github',
    ...(sourceHost ? { host: sourceHost } : {}),
    ...(sourceConnectionId ? { connectionId: sourceConnectionId } : {}),
  };
}

/** Git host of the repository a base-image bump goes to (image targets: Target.sourceProvider, default GitHub). */
export function baseImageProvider(target: Target): GitProviderKey {
  if (target.kind === 'image' && target.sourceRepo) return target.sourceProvider ?? 'github';
  return target.provider ?? 'github';
}

/** The request as a repo-target Dockerfile FROM bump (shape 1). Pure; idempotent. */
export function toDockerfileRequest(req: RemediationRequest, change: BaseImageChange): RemediationRequest {
  const context = req.context.includes(NOTE_HEADING) ? req.context : `${renderBaseImageNote(change)}\n\n${req.context}`.trim();
  if (change.via === 'dockerfile-asset') return { ...req, context };
  const { parent: _parent, ...fixRest } = req.fix;
  const a = req.finding.asset;
  return {
    ...req,
    target: sourceRepoTarget(req.target, change.repo),
    finding: {
      ...req.finding,
      asset: {
        ...a,
        kind: 'image',
        ecosystem: 'oci',
        name: change.image,
        version: change.from,
        location: { targetId: a.location.targetId, manifestPath: change.dockerfilePath, direct: true },
      },
    },
    fix: { ...fixRest, currentVersion: change.from, targetVersion: change.to, bump: change.bump },
    context,
  };
}

/**
 * Base-image remediator (key 'base-image-bump'): replaces BaseImageBumpRemediator in the registry. Same Renovate run,
 * plus image targets with a source repository, the variant guard, Dockerfile-only scope and the base-image PR note.
 */
export class DockerfileBaseImageRemediator extends BaseImageBumpRemediator {
  /** An image target's PR goes to its source repository's host (an explicit `provider` option still wins). */
  protected override providerFor(req: RemediationRequest): GitProviderKey {
    return this.opts.provider ?? baseImageProvider(req.target);
  }

  override supports(req: RemediationRequest): boolean {
    return this.onPrHost(req) && baseImageChange(req) !== null;
  }

  override buildConfig(req: RemediationRequest): RenovateConfig {
    const change = baseImageChange(req);
    if (!change) throw new Error('base-image-bump: request not supported for this finding');
    return buildBaseImageConfig(toDockerfileRequest(req, change), this.opts);
  }

  protected override depNames(req: RemediationRequest): string[] {
    const change = baseImageChange(req);
    return imageNameVariants(change ? change.image : req.finding.asset.name);
  }

  override async propose(req: RemediationRequest): Promise<RemediationOutcome> {
    const change = baseImageChange(req);
    if (!change) throw new Error(`${this.key}: request not supported for this finding`);
    return super.propose(toDockerfileRequest(req, change));
  }
}
