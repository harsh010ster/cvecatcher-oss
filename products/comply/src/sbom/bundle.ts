/**
 * The workspace SBOM bundle for a release or an audit: one zip with every repository's latest SBOM in the
 * requested format(s), an optional DSSE attestation per document, and `index.json` (machine-readable) plus `INDEX.md`
 * (for people) listing each repository, revision, component counts per provenance label, named gaps and the sha256
 * of every file. Repositories without an SBOM yet are listed as such, never silently left out.
 */
import type { Sbom, Target } from '@cvecatcher/contracts';
import { sha256Hex } from '@cvecatcher/contracts';
import { cmp } from '../util.js';
import { exportCycloneDx16, serializeSbomDocument } from './cyclonedx-export.js';
import { buildExportModel, type ComponentFacts } from './model.js';
import { provenanceCounts, type ComponentProvenance } from './provenance.js';
import { signSbomExport, type SbomExportFormat, type Signer } from './signing.js';
import { exportSpdx23 } from './spdx-export.js';
import { buildZip } from './zip.js';

export interface BundleRepoInput {
  target: Target;
  /** The repository's latest SBOM; null when it was never scanned. */
  sbom: Sbom | null;
  facts?: ReadonlyMap<string, ComponentFacts>;
}

export interface BundleFile {
  path: string;
  kind: 'sbom' | 'attestation';
  format: SbomExportFormat;
  sha256: string;
  bytes: number;
}

export interface BundleIndexRow {
  targetId: string;
  repo: string;
  status: 'ok' | 'no-sbom';
  sbomId?: string;
  sourceRevision?: string;
  generatedAt?: string;
  components?: number;
  provenance?: Record<ComponentProvenance, number>;
  gaps?: number;
  files: BundleFile[];
}

export interface BundleIndex {
  kind: 'cvecatcher-sbom-bundle';
  version: 1;
  generatedAt: string;
  formats: SbomExportFormat[];
  signed: boolean;
  repos: BundleIndexRow[];
}

export interface BuildBundleOptions {
  formats: readonly SbomExportFormat[];
  generatedAt: string;
  signer?: Signer;
}

/** Directory name of a repository inside the bundle: readable, filesystem-safe, unique (target id hash suffix). */
export function bundleDirOf(target: Pick<Target, 'id' | 'ref'>): string {
  const readable = target.ref.replace(/^[a-z]+:\/\//i, '').replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._]+/, '').slice(0, 80) || 'repo';
  return `repos/${readable}-${sha256Hex(target.id).slice(0, 8)}`;
}

const EXT: Record<SbomExportFormat, string> = { cyclonedx: 'cdx.json', spdx: 'spdx.json' };

export async function buildSbomBundle(repos: readonly BundleRepoInput[], opts: BuildBundleOptions): Promise<{ zip: Uint8Array; index: BundleIndex }> {
  const formats = [...new Set(opts.formats)].sort(cmp) as SbomExportFormat[];
  if (formats.length === 0) throw new Error('at least one SBOM format is required');
  const files: { path: string; content: string }[] = [];
  const rows: BundleIndexRow[] = [];
  for (const r of [...repos].sort((a, b) => cmp(a.target.ref, b.target.ref) || cmp(a.target.id, b.target.id))) {
    if (!r.sbom) {
      rows.push({ targetId: r.target.id, repo: r.target.ref, status: 'no-sbom', files: [] });
      continue;
    }
    const dir = bundleDirOf(r.target);
    const model = buildExportModel(r.sbom, r.target, r.facts);
    const row: BundleIndexRow = {
      targetId: r.target.id,
      repo: r.target.ref,
      status: 'ok',
      sbomId: r.sbom.id,
      sourceRevision: r.sbom.sourceRevision,
      generatedAt: r.sbom.generatedAt,
      components: model.components.length,
      provenance: provenanceCounts(r.sbom.components),
      gaps: model.gaps.length,
      files: [],
    };
    for (const format of formats) {
      const doc = format === 'cyclonedx' ? exportCycloneDx16(r.sbom, r.target, r.facts) : exportSpdx23(r.sbom, r.target, r.facts);
      const text = serializeSbomDocument(doc);
      const path = `${dir}/sbom.${EXT[format]}`;
      files.push({ path, content: text });
      row.files.push({ path, kind: 'sbom', format, sha256: sha256Hex(text), bytes: Buffer.byteLength(text, 'utf8') });
      if (opts.signer) {
        const env = serializeSbomDocument(await signSbomExport(doc, format, r.sbom, r.target, opts.signer));
        const apath = `${dir}/sbom.${EXT[format]}.dsse.json`;
        files.push({ path: apath, content: env });
        row.files.push({ path: apath, kind: 'attestation', format, sha256: sha256Hex(env), bytes: Buffer.byteLength(env, 'utf8') });
      }
    }
    rows.push(row);
  }
  const index: BundleIndex = { kind: 'cvecatcher-sbom-bundle', version: 1, generatedAt: opts.generatedAt, formats, signed: !!opts.signer, repos: rows };
  const zip = buildZip(
    [{ path: 'index.json', content: serializeSbomDocument(index) }, { path: 'INDEX.md', content: renderBundleIndex(index) }, ...files],
    opts.generatedAt,
  );
  return { zip, index };
}

export function renderBundleIndex(index: BundleIndex): string {
  const lines = [
    '# SBOM bundle',
    '',
    `Generated ${index.generatedAt} by cvecatcher. Formats: ${index.formats.join(', ')}.${index.signed ? ' Every document has a DSSE-signed in-toto attestation next to it.' : ''}`,
    '',
    'Provenance labels: lockfile (exact, from a lockfile), manifest (exact, declared), resolved (computed transitive), estimated (range or unknown version), fingerprint (identified from files), package-db (OS packages).',
    '',
    '| Repository | Revision | Components | lockfile / manifest / resolved / estimated / fingerprint / package-db | Named gaps |',
    '|---|---|---|---|---|',
  ];
  for (const r of index.repos) {
    if (r.status === 'no-sbom') {
      lines.push(`| ${r.repo} | (not scanned yet) | - | - | - |`);
      continue;
    }
    const p = r.provenance!;
    lines.push(`| ${r.repo} | ${r.sourceRevision} | ${r.components} | ${p.lockfile} / ${p.manifest} / ${p.resolved} / ${p.estimated} / ${p.fingerprint} / ${p['package-db']} | ${r.gaps} |`);
  }
  lines.push('', 'File checksums (sha256) are in index.json.', '');
  return lines.join('\n');
}
