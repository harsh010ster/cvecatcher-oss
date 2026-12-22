/**
 * POST /v1/targets/:targetId/uploads, SBOMs and dependency files pushed by the customer's CI.
 *
 * Bodies (one upload per request):
 * - application/json: { sourceRevision?, basePath?, sbom: <document object or JSON string> } or
 *   { sourceRevision?, files: [{ path, content } | { path, contentBase64 }] }
 * - application/vnd.cyclonedx+json, application/spdx+json: the SBOM itself; sourceRevision / basePath from the query
 * - multipart/form-data: part "sbom" (file) or parts "file" whose filename is the repo-relative path; fields
 *   "sourceRevision", "basePath"
 *
 * The work is done by an injected UploadIngestor (@cvecatcher/inventory UploadIngestService): validation, the
 * readers-only inventory (nothing uploaded is ever executed), idempotency per (target, sourceRevision, content hash),
 * storage through SbomRepository and the hand-off to detect. 201 = stored, 200 = duplicate / unchanged.
 * Content is never logged or audited: only counts, ids and the outcome.
 */
import type { IncomingMessage } from 'node:http';
import type { Target, TenantContext } from '@cvecatcher/contracts';
import type { ApiDeps } from '../deps.js';
import { HttpError, isRecord } from '../http.js';
import type { Permission } from '../rbac.js';
import type { RequestContext, Route } from '../router.js';

// ---------------------------------------------------------------- the ingestor port (UploadIngestService)
export interface UploadFilePayload {
  path: string;
  content: Uint8Array;
}
export type UploadPayload =
  | { kind: 'sbom'; content: string | Uint8Array; sourceRevision?: string; basePath?: string }
  | { kind: 'files'; files: UploadFilePayload[]; sourceRevision?: string };

export interface UploadOutcomeReply {
  outcome: 'stored' | 'unchanged' | 'duplicate';
  sbomId: string;
  uploadId: string;
  sourceRevision: string;
  contentHash: string;
  format: string | null;
  components: number;
  coverageGaps: string[];
  detectRequested: boolean;
}

/** Structural view of @cvecatcher/inventory UploadIngestService. */
export interface UploadIngestor {
  ingest(ctx: TenantContext, target: Target, input: UploadPayload): Promise<UploadOutcomeReply>;
}

/**
 * What this route needs beyond ApiDeps. TODO: add `uploads?: UploadIngestor` and
 * `uploadMaxBodyBytes?: number` to ApiDeps (apps/api/src/deps.ts).
 */
export interface UploadRouteDeps {
  uploads?: UploadIngestor;
  uploadMaxBodyBytes?: number;
  targets?: { get(ctx: TenantContext, targetId: string): Promise<Target | null> };
}

/**
 * TODO(contract-change): a dedicated `inventory.upload` permission held by a CI-only role (or a tenant-scoped API key
 * scope "inventory:upload") so a CI token cannot change tenant configuration. Until rbac.ts has it, uploads need the
 * closest existing permission that already changes tenant data: `teams.write` (tenant-admin).
 */
export const UPLOAD_PERMISSION: Permission = 'teams.write';

/** 200 MB of files (+ base64 / multipart overhead). */
export const DEFAULT_UPLOAD_MAX_BODY_BYTES = 280 * 1024 * 1024;

// ---------------------------------------------------------------- body parsing
export async function readRawBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > maxBytes) throw new HttpError(413, 'payload too large');
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const b = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    size += b.length;
    if (size > maxBytes) throw new HttpError(413, 'payload too large');
    chunks.push(b);
  }
  return Buffer.concat(chunks);
}

const optString = (v: unknown, name: string): string | undefined => {
  if (v === undefined || v === null || v === '') return undefined;
  if (typeof v !== 'string') throw new HttpError(400, `${name} must be a string`);
  return v;
};

function base64(v: string, path: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(v.replace(/\s+/g, ''))) throw new HttpError(400, 'contentBase64 is not base64', { path });
  return Buffer.from(v, 'base64');
}

/** JSON body -> UploadPayload. */
export function payloadFromJson(body: unknown): UploadPayload {
  if (!isRecord(body)) throw new HttpError(400, 'body must be a JSON object');
  const sourceRevision = optString(body['sourceRevision'], 'sourceRevision');
  const hasSbom = body['sbom'] !== undefined;
  const hasFiles = body['files'] !== undefined;
  if (hasSbom === hasFiles) throw new HttpError(400, 'send exactly one of "sbom" or "files"');
  if (hasSbom) {
    const s = body['sbom'];
    const content = typeof s === 'string' ? s : isRecord(s) ? JSON.stringify(s) : null;
    if (content === null) throw new HttpError(400, 'sbom must be a JSON object or a string');
    const basePath = optString(body['basePath'], 'basePath');
    return { kind: 'sbom', content, ...(sourceRevision ? { sourceRevision } : {}), ...(basePath ? { basePath } : {}) };
  }
  const files = body['files'];
  if (!Array.isArray(files)) throw new HttpError(400, 'files must be an array');
  return {
    kind: 'files',
    files: files.map((f, i) => {
      if (!isRecord(f) || typeof f['path'] !== 'string') throw new HttpError(400, `files[${i}].path must be a string`);
      const path = f['path'];
      if (typeof f['content'] === 'string') return { path, content: Buffer.from(f['content'], 'utf8') };
      if (typeof f['contentBase64'] === 'string') return { path, content: base64(f['contentBase64'], path) };
      throw new HttpError(400, `files[${i}] needs "content" (UTF-8) or "contentBase64"`);
    }),
    ...(sourceRevision ? { sourceRevision } : {}),
  };
}

interface MultipartPart {
  name: string;
  filename?: string;
  data: Buffer;
}

function dispositionParam(header: string, key: string): string | undefined {
  const ext = new RegExp(`(?:^|;)\\s*${key}\\*=([^;]*)`, 'i').exec(header);
  if (ext) {
    const m = /^(?:UTF-8|utf-8)''(.*)$/.exec(ext[1]!.trim());
    if (m) {
      try {
        return decodeURIComponent(m[1]!);
      } catch {
        throw new HttpError(400, 'malformed multipart filename');
      }
    }
  }
  const q = new RegExp(`(?:^|;)\\s*${key}="((?:[^"\\\\]|\\\\.)*)"`, 'i').exec(header);
  if (q) return q[1]!.replace(/\\(.)/g, '$1');
  const t = new RegExp(`(?:^|;)\\s*${key}=([^;\\s]+)`, 'i').exec(header);
  return t?.[1];
}

/** Minimal RFC 7578 multipart/form-data parser over a buffered body. */
export function parseMultipart(body: Buffer, contentType: string): MultipartPart[] {
  const b = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType);
  const boundary = b?.[1] ?? b?.[2];
  if (!boundary || boundary.length > 200) throw new HttpError(400, 'multipart boundary missing');
  const delim = Buffer.from(`--${boundary}`);
  const parts: MultipartPart[] = [];
  let pos = body.indexOf(delim);
  if (pos < 0) throw new HttpError(400, 'malformed multipart body');
  for (;;) {
    pos += delim.length;
    if (body.subarray(pos, pos + 2).toString() === '--') break;
    if (body.subarray(pos, pos + 2).toString() !== '\r\n') throw new HttpError(400, 'malformed multipart body');
    pos += 2;
    const headEnd = body.indexOf('\r\n\r\n', pos);
    if (headEnd < 0) throw new HttpError(400, 'malformed multipart body');
    const headers = body.subarray(pos, headEnd).toString('utf8').split('\r\n');
    const next = body.indexOf(Buffer.concat([Buffer.from('\r\n'), delim]), headEnd + 4);
    if (next < 0) throw new HttpError(400, 'malformed multipart body');
    const disposition = headers.find((h) => /^content-disposition:/i.test(h));
    const name = disposition ? dispositionParam(disposition.slice(disposition.indexOf(':') + 1), 'name') : undefined;
    if (!name) throw new HttpError(400, 'multipart part without a name');
    const filename = dispositionParam(disposition!.slice(disposition!.indexOf(':') + 1), 'filename');
    parts.push({ name, ...(filename !== undefined ? { filename } : {}), data: body.subarray(headEnd + 4, next) });
    pos = next + 2;
  }
  return parts;
}

export function payloadFromMultipart(parts: MultipartPart[]): UploadPayload {
  const field = (n: string) => {
    const p = parts.filter((x) => x.name === n && x.filename === undefined);
    if (p.length > 1) throw new HttpError(400, `field ${n} given twice`);
    return p[0] ? p[0].data.toString('utf8').trim() || undefined : undefined;
  };
  const sourceRevision = field('sourceRevision');
  const basePath = field('basePath');
  const sboms = parts.filter((p) => p.name === 'sbom');
  const files = parts.filter((p) => p.name === 'file' || p.name === 'files');
  if (sboms.length + (files.length ? 1 : 0) !== 1 || sboms.length > 1) throw new HttpError(400, 'send exactly one "sbom" part or one or more "file" parts');
  if (sboms.length) return { kind: 'sbom', content: sboms[0]!.data, ...(sourceRevision ? { sourceRevision } : {}), ...(basePath ? { basePath } : {}) };
  return {
    kind: 'files',
    files: files.map((p) => {
      if (!p.filename) throw new HttpError(400, 'each file part needs a filename (the repo-relative path)');
      return { path: p.filename, content: p.data };
    }),
    ...(sourceRevision ? { sourceRevision } : {}),
  };
}

const SBOM_MEDIA_TYPES = /^application\/(vnd\.cyclonedx\+json|spdx\+json)\b/i;

export async function readUploadPayload(ctx: RequestContext, maxBytes: number): Promise<UploadPayload> {
  const ct = String(ctx.req.headers['content-type'] ?? '');
  const body = await readRawBody(ctx.req, maxBytes);
  if (/^multipart\/form-data\b/i.test(ct)) return payloadFromMultipart(parseMultipart(body, ct));
  if (SBOM_MEDIA_TYPES.test(ct)) {
    const sourceRevision = ctx.url.searchParams.get('sourceRevision') ?? undefined;
    const basePath = ctx.url.searchParams.get('basePath') ?? undefined;
    return { kind: 'sbom', content: body, ...(sourceRevision ? { sourceRevision } : {}), ...(basePath ? { basePath } : {}) };
  }
  if (/^application\/(.+\+)?json\b/i.test(ct)) {
    let json: unknown;
    try {
      json = JSON.parse(body.toString('utf8'));
    } catch {
      throw new HttpError(400, 'invalid JSON body');
    }
    return payloadFromJson(json);
  }
  throw new HttpError(415, 'content-type must be application/json, multipart/form-data, application/vnd.cyclonedx+json or application/spdx+json');
}

// ---------------------------------------------------------------- route
interface RejectionLike {
  name: string;
  code: string;
  status: number;
  message: string;
  path?: string;
}
function isRejection(e: unknown): e is RejectionLike {
  return e instanceof Error && e.name === 'UploadRejectedError' && typeof (e as unknown as RejectionLike).code === 'string';
}

const TARGET_ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$/;

export const uploadRoutes: Route[] = [
  {
    method: 'POST',
    path: '/v1/targets/:targetId/uploads',
    permission: UPLOAD_PERMISSION,
    async handler(ctx) {
      const deps = ctx.deps as ApiDeps & UploadRouteDeps;
      if (!deps.uploads || !deps.targets) throw new HttpError(503, 'uploads are not configured');
      const targetId = ctx.params['targetId']!;
      if (!TARGET_ID.test(targetId)) throw new HttpError(400, 'invalid target id');
      const target = await deps.targets.get(ctx.tenant, targetId);
      if (!target) throw new HttpError(404, 'target not found');

      const payload = await readUploadPayload(ctx, deps.uploadMaxBodyBytes ?? DEFAULT_UPLOAD_MAX_BODY_BYTES);
      let result: UploadOutcomeReply;
      try {
        result = await deps.uploads.ingest(ctx.tenant, target, payload);
      } catch (e) {
        if (isRejection(e)) {
          ctx.logger.info('upload rejected', { target_id: targetId, code: e.code });
          throw new HttpError(e.status === 413 ? 413 : 400, e.message, { code: e.code, ...(e.path ? { path: e.path } : {}) });
        }
        throw e;
      }
      await ctx.audit('inventory.upload', { type: 'target', id: targetId }, {
        outcome: result.outcome,
        sbomId: result.sbomId,
        uploadId: result.uploadId,
        sourceRevision: result.sourceRevision,
        format: result.format,
        components: result.components,
        files: payload.kind === 'files' ? payload.files.length : 0,
      });
      return { status: result.outcome === 'stored' ? 201 : 200, json: { targetId, ...result } };
    },
  },
];
