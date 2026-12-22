/**
 * Ingestion of one CI upload, shared by the API route (and anything else that receives uploads).
 *
 * 1. Identity first (cheap): content hash + sourceRevision -> deterministic SBOM id. An upload whose id is already
 *    stored is a duplicate: nothing is parsed or read again (idempotent per target, sourceRevision, content hash).
 * 2. Build the SBOM (UploadInventorySource: SBOM mapping or readers-only directory inventory).
 * 3. Same component set as the target's latest SBOM -> 'unchanged' (no new version, nothing for detect), exactly like
 *    InventoryActivities.generateAndStoreSbom. Otherwise store it through SbomRepository and prune to the retention.
 * 4. Continue like a push whose inventory changed: Dependency-Track upload (best effort) and UploadPipeline
 *    (the integrator wires it to the detect daemon: see pipeline.ts).
 */
import { createHash } from 'node:crypto';
import { DEFAULT_RETENTION, type DependencyTrackClient, type Sbom, type SbomRepository, type Target, type TenantContext } from '@cvecatcher/contracts';
import { componentSetHash } from '../cyclonedx.js';
import { DEFAULT_UPLOAD_LIMITS, type UploadLimits } from './limits.js';
import { fileSetHash, validateUploadedFiles } from './files.js';
import { parseUploadedSbom, type UploadedSbomFormat } from './sbom.js';
import { uploadSbomId, uploadSourceRevision, type UploadInput, type UploadedInventory } from './source.js';
import type { UploadPipeline } from './pipeline.js';

export type UploadOutcome = 'stored' | 'unchanged' | 'duplicate';

export interface UploadResult {
  outcome: UploadOutcome;
  /** The stored SBOM (for 'unchanged': the target's existing latest SBOM). */
  sbomId: string;
  /** Id of this upload: the SBOM id it is (or would be) stored under. */
  uploadId: string;
  sourceRevision: string;
  contentHash: string;
  format: UploadedSbomFormat | 'files' | null;
  components: number;
  coverageGaps: string[];
  /** True when the detect path was started (or re-signalled) for this upload. */
  detectRequested: boolean;
}

export interface UploadIdentity {
  contentHash: string;
  sourceRevision: string;
  uploadId: string;
}

/** The SBOM builder the service needs (UploadInventorySource implements it). */
export interface UploadSbomBuilder {
  fromUpload(ctx: TenantContext, target: Target, input: UploadInput): Promise<UploadedInventory>;
}

export interface UploadIngestServiceDeps {
  source: UploadSbomBuilder;
  sboms: Pick<SbomRepository, 'get' | 'latest' | 'put' | 'prune'>;
  pipeline: UploadPipeline;
  /** Optional, like the inventory workflow: changed SBOMs are pushed to Dependency-Track (best effort). */
  dependencyTrack?: DependencyTrackClient;
  /** Tenant retention (TenantRepository.get(...).retention.sbomVersionsKept). Default DEFAULT_RETENTION. */
  sbomVersionsKept?: (ctx: TenantContext) => Promise<number> | number;
  limits?: Partial<UploadLimits>;
}

export class UploadIngestService {
  private readonly limits: UploadLimits;
  constructor(private readonly deps: UploadIngestServiceDeps) {
    this.limits = { ...DEFAULT_UPLOAD_LIMITS, ...deps.limits };
  }

  /** Content hash, sourceRevision and upload id, without parsing more than the format check. Throws UploadRejectedError. */
  identity(ctx: TenantContext, target: Target, input: UploadInput): UploadIdentity {
    let contentHash: string;
    if (input.kind === 'sbom') {
      parseUploadedSbom(input.content, this.limits); // validate before anything is stored or hashed into an id
      contentHash = createHash('sha256').update(input.content).digest('hex');
    } else {
      contentHash = fileSetHash(validateUploadedFiles(input.files, this.limits));
    }
    const sourceRevision = uploadSourceRevision(input.sourceRevision, contentHash);
    return { contentHash, sourceRevision, uploadId: uploadSbomId({ tenantId: ctx.tenantId, targetId: target.id, sourceRevision, contentHash }) };
  }

  async ingest(ctx: TenantContext, target: Target, input: UploadInput): Promise<UploadResult> {
    if (target.tenantId !== ctx.tenantId) throw new Error('target belongs to another tenant');
    const log = ctx.logger.child({ target_id: target.id, source: 'upload' });
    const id = this.identity(ctx, target, input);

    const existing = await this.deps.sboms.get(ctx, id.uploadId);
    if (existing) {
      // A retried upload (CI re-run of the same commit, or a client retry after a lost response). If it is still the
      // target's latest SBOM, re-signal detect: harmless (matching is idempotent) and covers a pipeline call that
      // failed after the SBOM was stored.
      const latest = await this.deps.sboms.latest(ctx, target.id);
      const isLatest = latest?.id === existing.id;
      if (isLatest) await this.deps.pipeline.sbomUploaded({ tenantId: ctx.tenantId, targetId: target.id, sbomId: existing.id, sourceRevision: existing.sourceRevision, previousSbomId: null });
      log.info('upload is a duplicate', { sbom_id: existing.id, detect_requested: isLatest });
      return this.result('duplicate', existing, id, null, isLatest);
    }

    const built = await this.deps.source.fromUpload(ctx, target, input);
    const sbom: Sbom = { ...built.sbom, id: id.uploadId };
    const previous = await this.deps.sboms.latest(ctx, target.id);
    if (previous && componentSetHash(previous.components) === componentSetHash(sbom.components)) {
      log.info('uploaded inventory unchanged', { sbom_id: previous.id, components: sbom.components.length });
      return { ...this.result('unchanged', previous, id, built.format, false), components: sbom.components.length, coverageGaps: sbom.coverageGaps ?? [] };
    }

    await this.deps.sboms.put(ctx, sbom);
    const keep = Math.max(1, (await this.deps.sbomVersionsKept?.(ctx)) ?? DEFAULT_RETENTION.sbomVersionsKept);
    const pruned = await this.deps.sboms.prune(ctx, keep);
    log.info('uploaded sbom stored', { sbom_id: sbom.id, format: built.format, components: sbom.components.length, files: built.fileCount ?? 0, pruned });

    if (this.deps.dependencyTrack) {
      try {
        await this.deps.dependencyTrack.uploadSbom(ctx, target, sbom);
      } catch (e) {
        log.warn('dependency-track upload failed for uploaded sbom', { sbom_id: sbom.id, error: e instanceof Error ? e.name : 'unknown' });
      }
    }
    await this.deps.pipeline.sbomUploaded({ tenantId: ctx.tenantId, targetId: target.id, sbomId: sbom.id, sourceRevision: sbom.sourceRevision, previousSbomId: previous?.id ?? null });
    return this.result('stored', sbom, id, built.format, true);
  }

  private result(outcome: UploadOutcome, sbom: Sbom, id: UploadIdentity, format: UploadResult['format'], detectRequested: boolean): UploadResult {
    return {
      outcome,
      sbomId: sbom.id,
      uploadId: id.uploadId,
      sourceRevision: id.sourceRevision,
      contentHash: id.contentHash,
      format,
      components: sbom.components.length,
      coverageGaps: sbom.coverageGaps ?? [],
      detectRequested,
    };
  }
}
