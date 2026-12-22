/**
 * Dependency-Track REST client (API v1). The API key is read per call from the SecretStore and is never logged.
 * - uploadSbom: PUT /api/v1/bom (autoCreate, projectName = target.ref, projectVersion = sbom.sourceRevision, isLatest),
 *   then GET /api/v1/project/lookup to return the project UUID.
 * - pushVex: Dependency-Track ingests CycloneDX VEX only, so OpenVEX is translated (openVexToCycloneDxVex) and sent
 *   with PUT /api/v1/vex to the target's latest project version.
 */
import type { DependencyTrackClient, HttpClient, OpenVexDocument, SecretStore, Sbom, Target, TenantContext } from '@cvecatcher/contracts';
import { openVexToCycloneDxVex, sbomToCycloneDx } from './cyclonedx.js';

export const DEPENDENCY_TRACK_API_KEY_SECRET = 'dependency-track-api-key';

export class DependencyTrackError extends Error {
  constructor(readonly operation: string, readonly status: number, detail = '') {
    super(`Dependency-Track ${operation} failed with HTTP ${status}${detail ? `: ${detail}` : ''}`);
    this.name = 'DependencyTrackError';
  }
}

export class DependencyTrackConfigError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = 'DependencyTrackConfigError';
  }
}

export interface DependencyTrackRestClientOptions {
  http: HttpClient;
  secrets: SecretStore;
  /** e.g. "https://dtrack.internal:8081" (the API server, not the frontend). */
  baseUrl: string;
  /** Secret name in the tenant's SecretStore. */
  apiKeySecret?: string;
  timeoutMs?: number;
}

interface ProjectSummary {
  uuid: string;
  name?: string;
  version?: string;
  isLatest?: boolean;
  lastBomImport?: number;
}

const toBase64 = (s: string) => Buffer.from(s, 'utf8').toString('base64');

export class DependencyTrackRestClient implements DependencyTrackClient {
  private readonly base: string;
  constructor(private readonly opts: DependencyTrackRestClientOptions) {
    this.base = opts.baseUrl.replace(/\/+$/, '');
  }

  private async apiKey(ctx: TenantContext): Promise<string> {
    const key = await this.opts.secrets.get(ctx.tenantId, this.opts.apiKeySecret ?? DEPENDENCY_TRACK_API_KEY_SECRET);
    if (!key) throw new DependencyTrackConfigError('Dependency-Track API key is not configured for this tenant');
    return key;
  }

  private async call<T>(ctx: TenantContext, operation: string, method: 'GET' | 'PUT', path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = { 'x-api-key': await this.apiKey(ctx), accept: 'application/json' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const res = await this.opts.http.request({
      method,
      url: `${this.base}${path}`,
      headers,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      timeoutMs: this.opts.timeoutMs ?? 60_000,
    });
    if (res.status < 200 || res.status >= 300) {
      ctx.logger.warn('dependency-track request failed', { operation, status: res.status });
      throw new DependencyTrackError(operation, res.status);
    }
    const text = new TextDecoder().decode(res.body);
    if (!text) return undefined as T;
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new DependencyTrackError(operation, res.status, 'response is not JSON');
    }
  }

  async uploadSbom(ctx: TenantContext, target: Target, sbom: Sbom): Promise<{ projectUuid: string }> {
    if (sbom.targetId !== target.id) throw new Error('sbom does not belong to target');
    const bom = sbomToCycloneDx(sbom, target);
    await this.call<{ token?: string }>(ctx, 'upload-bom', 'PUT', '/api/v1/bom', {
      projectName: target.ref,
      projectVersion: sbom.sourceRevision,
      autoCreate: true,
      isLatest: true,
      bom: toBase64(JSON.stringify(bom)),
    });
    const q = new URLSearchParams({ name: target.ref, version: sbom.sourceRevision });
    const project = await this.call<ProjectSummary>(ctx, 'project-lookup', 'GET', `/api/v1/project/lookup?${q.toString()}`);
    if (!project?.uuid) throw new DependencyTrackError('project-lookup', 200, 'no project uuid');
    ctx.logger.info('sbom uploaded to dependency-track', { target_id: target.id, sbom_id: sbom.id, project_uuid: project.uuid });
    return { projectUuid: project.uuid };
  }

  /** Finds the project version flagged isLatest (else the most recent BOM import) for target.ref. */
  async latestProjectUuid(ctx: TenantContext, target: Target): Promise<string | null> {
    const q = new URLSearchParams({ name: target.ref, excludeInactive: 'true' });
    const projects = (await this.call<ProjectSummary[]>(ctx, 'project-list', 'GET', `/api/v1/project?${q.toString()}`)) ?? [];
    const own = projects.filter((p) => p.uuid && p.name === target.ref);
    const latest = own.find((p) => p.isLatest) ?? [...own].sort((a, b) => (b.lastBomImport ?? 0) - (a.lastBomImport ?? 0))[0];
    return latest?.uuid ?? null;
  }

  async pushVex(ctx: TenantContext, target: Target, openVexJson: string): Promise<void> {
    let doc: OpenVexDocument;
    try {
      doc = JSON.parse(openVexJson) as OpenVexDocument;
    } catch {
      throw new Error('openVexJson is not valid JSON');
    }
    if (!doc || !Array.isArray(doc.statements)) throw new Error('openVexJson is not an OpenVEX document');
    const projectUuid = await this.latestProjectUuid(ctx, target);
    if (!projectUuid) throw new DependencyTrackError('vex-upload', 404, 'no Dependency-Track project for target; upload an SBOM first');
    const vex = openVexToCycloneDxVex(doc);
    await this.call(ctx, 'vex-upload', 'PUT', '/api/v1/vex', { project: projectUuid, vex: toBase64(JSON.stringify(vex)) });
    ctx.logger.info('vex pushed to dependency-track', { target_id: target.id, project_uuid: projectUuid, statements: vex.vulnerabilities.length });
  }
}
