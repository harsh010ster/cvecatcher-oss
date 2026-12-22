/**
 * An SBOM uploaded by the customer's CI (CycloneDX 1.4-1.6 JSON or SPDX 2.3 JSON) -> Sbom.
 * Validated and size-capped before parsing; mapped with cycloneDxToSbom (SPDX through spdxToCycloneDx first).
 * Manifest paths from the customer's runner (absolute workspace paths) are made repo-relative or dropped, so neither
 * the runner's directory layout nor anything outside the repository ends up in asset ids.
 */
import type { Sbom, TenantId } from '@cvecatcher/contracts';
import { cycloneDxToSbom, parseCycloneDxJson, InvalidCycloneDxError, type CdxBom, type CdxComponent, type CdxTool } from '../cyclonedx.js';
import { DEFAULT_UPLOAD_LIMITS, UploadRejectedError, unsafePathReason, type UploadLimits } from './limits.js';
import { spdxToCycloneDx, type SpdxDocument } from './spdx.js';

export type UploadedSbomFormat = 'cyclonedx-1.4' | 'cyclonedx-1.5' | 'cyclonedx-1.6' | 'spdx-2.3';
export const CYCLONEDX_SPEC_VERSIONS = ['1.4', '1.5', '1.6'] as const;

export interface ParsedUploadedSbom {
  format: UploadedSbomFormat;
  bom: CdxBom;
  /** The tool that produced the document (first tool in its metadata), if it names one. */
  tool: { name: string; version: string } | null;
}

function countComponents(list: CdxComponent[] | undefined): number {
  let n = 0;
  for (const c of list ?? []) if (c && typeof c === 'object') n += 1 + countComponents(c.components);
  return n;
}

function firstTool(bom: CdxBom): { name: string; version: string } | null {
  const tools = bom.metadata?.tools;
  const list: CdxTool[] = Array.isArray(tools) ? tools : tools?.components ?? [];
  const t = list.find((x) => x && typeof x.name === 'string' && x.name.trim());
  if (!t) return null;
  const clean = (s: string) => s.replace(/[^\w.@/+-]/g, '').slice(0, 64);
  return { name: clean(t.name!) || 'unknown', version: clean(t.version ?? '') || 'unknown' };
}

/**
 * Detects and validates an uploaded SBOM. Throws UploadRejectedError ('sbom-too-large', 'invalid-sbom',
 * 'unsupported-sbom-format'); messages never echo document content.
 */
export function parseUploadedSbom(content: string | Uint8Array, limits: Pick<UploadLimits, 'maxSbomBytes' | 'maxComponents'> = DEFAULT_UPLOAD_LIMITS): ParsedUploadedSbom {
  const bytes = typeof content === 'string' ? Buffer.byteLength(content, 'utf8') : content.byteLength;
  if (bytes > limits.maxSbomBytes) throw new UploadRejectedError('sbom-too-large', `SBOM exceeds ${limits.maxSbomBytes} bytes`);
  const text = typeof content === 'string' ? content : Buffer.from(content).toString('utf8');
  const head = text.trimStart().slice(0, 64);
  if (head.startsWith('<')) throw new UploadRejectedError('unsupported-sbom-format', 'XML SBOMs are not supported; upload CycloneDX JSON or SPDX 2.3 JSON');
  if (/^SPDXVersion:/i.test(head)) throw new UploadRejectedError('unsupported-sbom-format', 'SPDX tag-value is not supported; upload SPDX 2.3 JSON');
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new UploadRejectedError('invalid-sbom', 'SBOM is not valid JSON');
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new UploadRejectedError('invalid-sbom', 'SBOM is not a JSON object');
  const o = doc as Record<string, unknown>;

  let format: UploadedSbomFormat;
  let bom: CdxBom;
  if (o['bomFormat'] === 'CycloneDX') {
    const spec = o['specVersion'];
    if (typeof spec !== 'string' || !(CYCLONEDX_SPEC_VERSIONS as readonly string[]).includes(spec)) {
      throw new UploadRejectedError('unsupported-sbom-format', `CycloneDX specVersion must be one of ${CYCLONEDX_SPEC_VERSIONS.join(', ')}`);
    }
    try {
      bom = parseCycloneDxJson(text);
    } catch (e) {
      throw new UploadRejectedError('invalid-sbom', e instanceof InvalidCycloneDxError ? e.message : 'invalid CycloneDX document');
    }
    format = `cyclonedx-${spec}` as UploadedSbomFormat;
  } else if (typeof o['spdxVersion'] === 'string') {
    if (o['spdxVersion'] !== 'SPDX-2.3') throw new UploadRejectedError('unsupported-sbom-format', 'only SPDX-2.3 JSON is supported');
    if (o['packages'] !== undefined && !Array.isArray(o['packages'])) throw new UploadRejectedError('invalid-sbom', 'SPDX packages is not an array');
    if (o['relationships'] !== undefined && !Array.isArray(o['relationships'])) throw new UploadRejectedError('invalid-sbom', 'SPDX relationships is not an array');
    bom = spdxToCycloneDx(o as SpdxDocument);
    format = 'spdx-2.3';
  } else {
    throw new UploadRejectedError('unsupported-sbom-format', 'not a CycloneDX (bomFormat) or SPDX (spdxVersion) JSON document');
  }
  const n = countComponents(bom.components);
  if (n > limits.maxComponents) throw new UploadRejectedError('sbom-too-large', `SBOM lists more than ${limits.maxComponents} components`);
  return { format, bom, tool: firstTool(bom) };
}

/** Workspace roots of hosted CI runners: GitHub Actions (Linux, container, Windows), GitLab, Azure Pipelines. */
const CI_WORKSPACE_ROOTS: readonly RegExp[] = [
  /^\/home\/runner\/work\/[^/]+\/[^/]+\//,
  /^\/__w\/[^/]+\/[^/]+\//,
  /^\/github\/workspace\//,
  /^[A-Za-z]:\/a\/[^/]+\/[^/]+\//,
  // GitLab: /builds/<group>/<project>/ (nested groups need basePath = $CI_PROJECT_DIR; the CLI always sends it)
  /^\/builds\/[^/]+\/[^/]+\//,
  /^\/(?:home\/vsts|azp|agent)\/(?:_?work)\/\d+\/s\//,
];

/**
 * A manifest path as written by the uploader's tool -> repo-relative path, or null when it cannot be made relative
 * safely (absolute path outside a known workspace, "..", control characters).
 */
export function relativeManifestPath(raw: string, basePath?: string): string | null {
  let p = raw.replace(/\\/g, '/');
  if (basePath) {
    const base = basePath.replace(/\\/g, '/').replace(/\/+$/, '') + '/';
    if (p.startsWith(base)) p = p.slice(base.length);
  }
  for (const re of CI_WORKSPACE_ROOTS) {
    const m = re.exec(p);
    if (m) {
      p = p.slice(m[0].length);
      break;
    }
  }
  if (/^([A-Za-z]:)?\//.test(p)) return null;
  p = p.replace(/^(\.\/)+/, '');
  return unsafePathReason(p) ? null : p;
}

function rewritePaths(c: CdxComponent, basePath: string | undefined): CdxComponent {
  const out: CdxComponent = { ...c };
  if (c.properties) {
    out.properties = c.properties.flatMap((p) => {
      const isPath = p?.name === 'SrcFile' || /^syft:location:\d+:path$/.test(p?.name ?? '');
      if (!isPath || typeof p.value !== 'string') return [p];
      const rel = relativeManifestPath(p.value, basePath);
      return rel ? [{ ...p, value: rel }] : [];
    });
  }
  if (c.evidence?.occurrences) {
    out.evidence = {
      ...c.evidence,
      occurrences: c.evidence.occurrences.flatMap((o) => {
        const rel = o?.location ? relativeManifestPath(o.location, basePath) : null;
        return rel ? [{ ...o, location: rel }] : [];
      }),
    };
  }
  if (c.components) out.components = c.components.map((x) => rewritePaths(x, basePath));
  return out;
}

/** Copy of the BOM whose component manifest paths are repo-relative (or removed when they cannot be). */
export function withRelativeManifestPaths(bom: CdxBom, basePath?: string): CdxBom {
  return { ...bom, ...(bom.components ? { components: bom.components.map((c) => rewritePaths(c, basePath)) } : {}) };
}

export interface UploadedSbomToSbomOptions {
  tenantId: TenantId;
  targetId: string;
  generatedAt: string;
  sourceRevision: string;
  /** The uploader's workspace root (e.g. $GITHUB_WORKSPACE), stripped from manifest paths. */
  basePath?: string;
}

/** Generator label of uploaded SBOMs: "upload/<tool>" so stored SBOMs say they were pushed, and by what. */
export function uploadGenerator(tool: { name: string; version: string } | null, format: UploadedSbomFormat): { name: string; version: string } {
  return tool ? { name: `upload/${tool.name}`, version: tool.version } : { name: 'upload/unknown', version: format };
}

export function uploadedSbomToSbom(parsed: ParsedUploadedSbom, opts: UploadedSbomToSbomOptions): Sbom {
  return cycloneDxToSbom(withRelativeManifestPaths(parsed.bom, opts.basePath), {
    tenantId: opts.tenantId,
    targetId: opts.targetId,
    generatedAt: opts.generatedAt,
    generator: uploadGenerator(parsed.tool, parsed.format),
    sourceRevision: opts.sourceRevision,
  });
}
