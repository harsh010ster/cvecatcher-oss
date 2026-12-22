/**
 * BinaryInventorySource finds packaged and compiled third-party code committed to a repository (jars, wheels,
 * eggs, nupkgs, .so/.dll/.dylib/.node, Go and Rust executables, .NET assemblies) and loose Python metadata of vendored
 * site-packages. Files are read in memory, reduced to (path, size, name, version, how) and dropped.
 */
import { assetId, type Asset, type Logger, type TenantId } from '@cvecatcher/contracts';
import type { CodeTree, CodeTreeEntry } from '../vendored/code-tree.js';
import { sortComponents, type IdentifiedComponent } from '../vendored/components.js';
import { upstreamCpe } from '../vendored/fingerprint-source.js';
import {
  EGG_EXT, identifyJar, identifyNupkg, identifyPythonArchive, JAR_EXT, NUPKG_EXT, parseMetadataHeaders, pypiFinding, WHEEL_EXT,
} from './archives.js';
import { identifyExecutable } from './native.js';
import type { BinaryFinding, BinaryIdentification, BinaryIdentifier } from './types.js';

const NATIVE_EXT = /\.(so(\.\d+)*|dll|dylib|node|exe|pyd|a|lib)$/i;
/** Vendored site-packages: loose METADATA / PKG-INFO under these directories. */
const SITE_DIRS = /(^|\/)(site-packages|dist-packages|_vendor|vendor|vendored|third_party|thirdparty|lib\/python[\d.]*)\//i;
const LOOSE_META = /(^|\/)[^/]+\.(dist-info\/METADATA|egg-info\/PKG-INFO)$/;

/** Default identifier: archives by extension, executables by extension or exec bit + magic bytes. */
export const DEFAULT_BINARY_IDENTIFIER: BinaryIdentifier = {
  accepts(path, size, executable) {
    if (size <= 0 || /-(sources|javadoc)\.jar$/i.test(path)) return false;
    if (JAR_EXT.test(path) || WHEEL_EXT.test(path) || EGG_EXT.test(path) || NUPKG_EXT.test(path) || NATIVE_EXT.test(path)) return true;
    if (LOOSE_META.test(path) && SITE_DIRS.test(path)) return true;
    // extension-less executables (Go/Rust/C binaries); scripts are small and fail the magic check anyway
    return executable && size >= 64 * 1024 && !/\.[A-Za-z0-9]{1,5}$/.test(path.slice(path.lastIndexOf('/') + 1));
  },
  identify(path, bytes): BinaryIdentification {
    if (JAR_EXT.test(path)) return identifyJar(path, bytes);
    if (WHEEL_EXT.test(path) || EGG_EXT.test(path)) return identifyPythonArchive(path, bytes);
    if (NUPKG_EXT.test(path)) return identifyNupkg(path, bytes);
    if (LOOSE_META.test(path)) {
      const h = parseMetadataHeaders(new TextDecoder().decode(bytes.subarray(0, 64 * 1024)));
      const name = h.get('name'), version = h.get('version');
      return name && version ? { findings: [pypiFinding(name, version, path.endsWith('METADATA') ? 'dist-info:METADATA' : 'egg-info:PKG-INFO')], gaps: [] } : { findings: [], gaps: [] };
    }
    return identifyExecutable(path, bytes);
  },
};

export interface BinaryScanOptions {
  /** Workspace opt-in (reads files beyond dependency manifests). */
  enabled: boolean;
  /** Larger files are not read (named gap). Default 256 MiB. */
  maxFileBytes?: number;
  /** Stop after reading this many bytes in total (named gap). Default 1 GiB. */
  maxTotalBytes?: number;
}

export interface BinaryScanInput {
  tree: CodeTree;
  tenantId: TenantId;
  targetId: string;
  options: BinaryScanOptions;
}

export interface BinaryScanResult {
  components: IdentifiedComponent[];
  coverageGaps: string[];
  stats: { candidates: number; filesRead: number; bytesRead: number };
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const DEV = /(^|\/)(test|tests|testing|testdata|test-data|fixtures|examples?|samples?|benchmarks?|docs?)\//i;
const BUILD_TOOLS = /(^|\/)(gradle\/wrapper\/gradle-wrapper\.jar|\.mvn\/wrapper\/maven-wrapper\.jar)$/;

export function binaryComponent(path: string, f: BinaryFinding, tenantId: TenantId, targetId: string): IdentifiedComponent {
  const cpe = f.cpe ? upstreamCpe(f.cpe, f.matchable ? f.version : null) : undefined;
  const scope = f.scope ?? (DEV.test(path) ? 'development' : BUILD_TOOLS.test(path) ? 'build' : undefined);
  const asset: Asset = {
    id: assetId(tenantId, targetId, path, `${f.purl}${f.inner ? `#${f.inner}` : ''}`),
    tenantId,
    kind: 'package',
    ecosystem: f.ecosystem,
    purl: f.purl,
    name: f.name,
    version: f.version,
    location: { targetId, manifestPath: path, direct: true, ...(scope ? { scope } : {}) },
  };
  if (cpe) { asset.cpe = cpe; asset.vendor = f.cpe!.vendor; asset.product = f.cpe!.product; }
  if (!f.matchable) asset.versionStatus = 'unresolved';
  return { asset, certainty: f.certainty, evidence: [{ path, how: f.how, ...(f.inner ? { detail: `entry ${f.inner}` } : {}) }] };
}

export class BinaryInventorySource {
  constructor(private readonly deps: { identifier?: BinaryIdentifier; logger?: Logger } = {}) {}

  async scan(input: BinaryScanInput): Promise<BinaryScanResult> {
    const stats = { candidates: 0, filesRead: 0, bytesRead: 0 };
    if (!input.options.enabled) return { components: [], coverageGaps: [], stats };
    const id = this.deps.identifier ?? DEFAULT_BINARY_IDENTIFIER;
    const maxFile = input.options.maxFileBytes ?? 256 * 1024 * 1024;
    const maxTotal = input.options.maxTotalBytes ?? 1024 * 1024 * 1024;
    const components: IdentifiedComponent[] = [];
    const gaps: string[] = [];
    const entries = (await input.tree.list()).filter((e: CodeTreeEntry) => !e.gitlink && id.accepts(e.path, e.size, e.executable === true));
    stats.candidates = entries.length;
    for (const e of entries) {
      if (e.size > maxFile) { gaps.push(`binary: ${e.path} not read (larger than ${maxFile} bytes)`); continue; }
      if (stats.bytesRead + e.size > maxTotal) { gaps.push(`binary: ${e.path} not read (scan read budget of ${maxTotal} bytes used)`); continue; }
      let bytes: Uint8Array;
      try { bytes = await input.tree.read(e.path); } catch (err) {
        this.deps.logger?.warn('binary: file unreadable', { file: e.path, error: err instanceof Error ? err.name : 'unknown' });
        continue;
      }
      stats.filesRead++;
      stats.bytesRead += bytes.byteLength;
      let r: BinaryIdentification;
      try { r = id.identify(e.path, bytes); } catch (err) {
        gaps.push(`binary: ${e.path} could not be parsed (${err instanceof Error ? err.name : 'error'})`);
        continue;
      }
      for (const f of r.findings) {
        components.push(binaryComponent(e.path, f, input.tenantId, input.targetId));
        if (!f.matchable) gaps.push(`binary: ${f.name} ${f.version || '(no version)'} in ${e.path} (${f.how}) is not matched: version not exact`);
      }
      gaps.push(...r.gaps);
    }
    const seen = new Set<string>();
    const unique = components.filter((c) => (seen.has(c.asset.id) ? false : (seen.add(c.asset.id), true)));
    this.deps.logger?.info('binaries identified', { candidates: stats.candidates, files_read: stats.filesRead, bytes_read: stats.bytesRead, components: unique.length });
    return { components: sortComponents(unique), coverageGaps: [...new Set(gaps)].sort(cmp), stats };
  }
}
