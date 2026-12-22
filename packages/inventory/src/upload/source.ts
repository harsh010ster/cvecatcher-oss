/**
 * InventorySource "upload" (contracts v0.6 InventorySourceKey 'upload'): SBOMs and dependency files pushed by
 * the customer's CI. No repository access at all, and nothing uploaded is ever executed:
 * - an SBOM is parsed and mapped (parseUploadedSbom + cycloneDxToSbom);
 * - dependency files are written to a private temp dir and read by CdxgenRepoSource.fromDirectory with cdxgen OFF,
 *   the vendored scan OFF and a CommandRunner / GitHubClient that refuse every call (readers and static resolvers only).
 */
import { createHash } from 'node:crypto';
import { canonicalJson, sha256Hex, type Clock, type CommandRunner, type GitHubClient, type InventorySource, type Sbom, type SbomRepository, type Target, type TenantContext } from '@cvecatcher/contracts';
import { cycloneDxToSbom, parseCycloneDxJson } from '../cyclonedx.js';
import { CdxgenRepoSource, withGaps, type CdxgenRepoSourceDeps } from '../sources.js';
import { DEFAULT_UPLOAD_LIMITS, validCommitSha, type UploadLimits } from './limits.js';
import { dependencyFingerprint, fileSetHash, gitBlobSha, nodeUploadTempDirs, withUploadedFiles, type TempDirs, type UploadedFile } from './files.js';
import { parseUploadedSbom, uploadedSbomToSbom, type UploadedSbomFormat } from './sbom.js';

/** Thrown if anything on the upload path tries to run a command or reach a repository (a bug, never expected). */
export class UploadExecutionRefusedError extends Error {
  constructor(what: string) {
    super(`upload inventory never executes anything or reaches a repository (refused: ${what})`);
    this.name = 'UploadExecutionRefusedError';
  }
}

/** CommandRunner that refuses every command. The command line is not included in the error (it holds paths). */
export const REFUSING_COMMAND_RUNNER: CommandRunner = {
  async run(cmd) {
    throw new UploadExecutionRefusedError(`command ${cmd.bin}`);
  },
};

/** GitHubClient that refuses every call: an upload has no repository access. */
export const REFUSING_GITHUB_CLIENT: GitHubClient = {
  readFile: async () => { throw new UploadExecutionRefusedError('github.readFile'); },
  listRepoTeams: async () => { throw new UploadExecutionRefusedError('github.listRepoTeams'); },
  mergePullRequest: async () => { throw new UploadExecutionRefusedError('github.mergePullRequest'); },
  checkout: async () => { throw new UploadExecutionRefusedError('github.checkout'); },
};

/** The part of CdxgenRepoSource the upload path uses. */
export interface DirectoryInventory {
  fromDirectory(ctx: TenantContext, target: Target, root: string, sourceRevision: string): Promise<Sbom>;
}

/** Options a readers-only directory inventory may take: readers and static resolvers, nothing that runs a tool. */
export type ReadersOnlyOptions = Pick<CdxgenRepoSourceDeps, 'clock' | 'manifestSources' | 'gradleResolver' | 'mavenResolver' | 'sbtResolver' | 'clojureResolver' | 'exclude'>;

/**
 * CdxgenRepoSource configured for uploads: cdxgen off, vendored scan off (uploads hold no source trees), and a runner
 * and GitHub client that refuse every call. Pass `manifestSources: manifestSourcesFrom(adapters, { readersOnly: true })`
 * so every ecosystem comes from cvecatcher's own lockfile readers.
 */
export function createReadersOnlyDirectoryInventory(opts: ReadersOnlyOptions): DirectoryInventory {
  return new CdxgenRepoSource({
    ...opts,
    runner: REFUSING_COMMAND_RUNNER,
    github: REFUSING_GITHUB_CLIENT,
    cdxgen: false,
    vendored: false,
    sandbox: true,
  });
}

/** Deterministic SBOM id of an upload: same (tenant, target, sourceRevision, content hash) -> same id (idempotency). */
export function uploadSbomId(parts: { tenantId: string; targetId: string; sourceRevision: string; contentHash: string }): string {
  return `sbom_upl_${sha256Hex(canonicalJson(parts)).slice(0, 32)}`;
}

/** sourceRevision of an upload: the validated commit SHA, else an id derived from the content ("upload-<hash16>"). */
export function uploadSourceRevision(commitSha: string | undefined | null, contentHash: string): string {
  return commitSha ? validCommitSha(commitSha) : `upload-${contentHash.slice(0, 16)}`;
}

export interface UploadInventorySourceDeps {
  clock: Clock;
  /** Reads dependency-file uploads (createReadersOnlyDirectoryInventory). */
  directory: DirectoryInventory;
  /** Where nightly / safety-net inventory runs find the target's last upload. */
  sboms: Pick<SbomRepository, 'latest'>;
  limits?: Partial<UploadLimits>;
  tempDirs?: TempDirs;
  /**
   * Targets whose inventory comes only from uploads. Default: ref starts with "upload:" (e.g. "upload:acme/payments").
   * TODO(contract-change): Target.inventorySource?: InventorySourceKey would make this explicit.
   */
  isUploadTarget?: (target: Target) => boolean;
}

export interface SbomUploadInput {
  kind: 'sbom';
  content: string | Uint8Array;
  /** Commit SHA the SBOM was built from (validated). */
  sourceRevision?: string;
  /** Uploader's workspace root, stripped from manifest paths. */
  basePath?: string;
}
export interface FilesUploadInput {
  kind: 'files';
  files: UploadedFile[];
  sourceRevision?: string;
}
export type UploadInput = SbomUploadInput | FilesUploadInput;

export interface UploadedInventory {
  sbom: Sbom;
  /** sha256 of the uploaded document or file set. */
  contentHash: string;
  /** 'files' for dependency-file uploads. */
  format: UploadedSbomFormat | 'files';
  fileCount?: number;
}

export const isUploadTargetByRef = (t: Target): boolean => t.ref.startsWith('upload:');

export class UploadInventorySource implements InventorySource {
  readonly key = 'upload' as const;
  private readonly limits: UploadLimits;
  constructor(private readonly deps: UploadInventorySourceDeps) {
    this.limits = { ...DEFAULT_UPLOAD_LIMITS, ...deps.limits };
  }

  supports(target: Target): boolean {
    return (this.deps.isUploadTarget ?? isUploadTargetByRef)(target);
  }

  /**
   * Scheduled / safety-net inventory runs of an upload-only target: there is nothing to fetch, so the last uploaded
   * SBOM is the inventory (returned unchanged, so the run records no change). Before the first upload: an empty SBOM
   * that names the gap, never a silent "nothing found".
   */
  async generateSbom(ctx: TenantContext, target: Target, opts?: { previous?: Sbom | null }): Promise<Sbom> {
    const previous = opts?.previous ?? (await this.deps.sboms.latest(ctx, target.id));
    if (previous) return previous;
    const detail = 'no SBOM or dependency files have been uploaded for this target yet';
    const empty = cycloneDxToSbom(parseCycloneDxJson('{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'), {
      tenantId: ctx.tenantId, targetId: target.id, generatedAt: this.deps.clock.now().toISOString(),
      generator: { name: 'upload/none', version: '1' }, sourceRevision: 'upload-none',
    });
    return { ...withGaps(empty, [detail]), gaps: [{ kind: 'not-inventoried', count: 1, detail }] };
  }

  /** Builds the SBOM of one upload (never stores it). Throws UploadRejectedError for invalid input. */
  async fromUpload(ctx: TenantContext, target: Target, input: UploadInput): Promise<UploadedInventory> {
    if (input.kind === 'sbom') return this.fromSbom(ctx, target, input);
    return this.fromFiles(ctx, target, input);
  }

  async fromSbom(ctx: TenantContext, target: Target, input: Omit<SbomUploadInput, 'kind'>): Promise<UploadedInventory> {
    const parsed = parseUploadedSbom(input.content, this.limits);
    const contentHash = createHash('sha256').update(input.content).digest('hex');
    const sourceRevision = uploadSourceRevision(input.sourceRevision, contentHash);
    const sbom = uploadedSbomToSbom(parsed, {
      tenantId: ctx.tenantId, targetId: target.id, generatedAt: this.deps.clock.now().toISOString(), sourceRevision,
      ...(input.basePath ? { basePath: input.basePath } : {}),
    });
    const id = uploadSbomId({ tenantId: ctx.tenantId, targetId: target.id, sourceRevision, contentHash });
    ctx.logger.info('uploaded sbom mapped', { target_id: target.id, sbom_id: id, format: parsed.format, components: sbom.components.length });
    return { sbom: { ...sbom, id }, contentHash, format: parsed.format };
  }

  async fromFiles(ctx: TenantContext, target: Target, input: Omit<FilesUploadInput, 'kind'>): Promise<UploadedInventory> {
    if (input.sourceRevision) validCommitSha(input.sourceRevision);
    return withUploadedFiles(input.files, async (root, files) => {
      const contentHash = fileSetHash(files);
      const sourceRevision = uploadSourceRevision(input.sourceRevision, contentHash);
      const fingerprint = dependencyFingerprint(files.map((f) => ({ path: f.path, blobSha: gitBlobSha(f.content) })));
      const sbom = await this.deps.directory.fromDirectory(ctx, target, root, sourceRevision);
      if (sbom.tenantId !== ctx.tenantId || sbom.targetId !== target.id) throw new Error('directory inventory returned an SBOM for another target');
      const id = uploadSbomId({ tenantId: ctx.tenantId, targetId: target.id, sourceRevision, contentHash });
      ctx.logger.info('uploaded dependency files read', { target_id: target.id, sbom_id: id, files: files.length, components: sbom.components.length });
      return {
        sbom: { ...sbom, id, generator: { name: `upload/${sbom.generator.name}`, version: sbom.generator.version }, dependencyFingerprint: fingerprint },
        contentHash,
        format: 'files' as const,
        fileCount: files.length,
      };
    }, { limits: this.limits, tempDirs: this.deps.tempDirs ?? nodeUploadTempDirs });
  }
}

