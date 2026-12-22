/**
 * Dockerfile and docker-compose base images as inventory (second and third most common blind spot: 22 and 13
 * of 34 golden repositories). Reuses the WP-47 static discovery (`discoverImageReferences`: multi-stage, global ARG
 * defaults, compose `${VAR:-default}`), restricted to Dockerfiles and compose files, the two formats the census named.
 *
 * Each reference becomes an `oci` asset attributed to the file that names it (so the census no longer reports it):
 * name = familiar image name, version = tag (or digest), `exact` when the tag is written or comes from an ARG/compose
 * default, `unresolved` for an implicit `latest` or a variable without default. The packages INSIDE the image are not
 * known from the repository: the matcher names these assets as not checked, and the gap's fix is "add this image as
 * a target" (`imageTargetsOf` lists the references; `imageTargetSeeds` in image-refs.ts builds the targets).
 *
 * End of life: `endOfLifeImages` flags official images whose tag names a release line past its end of life, from the
 * small dated table `IMAGE_EOL` (vendor dates, checked against endoflife.date on `IMAGE_EOL_AS_OF`). The comparison
 * date is the SBOM's `generatedAt`, so output is deterministic for a given scan.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { assetId, type Asset, type Sbom } from '@cvecatcher/contracts';
import { DEFAULT_SKIP_DIRS } from './reconcile.js';
import {
  discoverImageReferences, imageRefFileKind, imageRefPurl,
  type DiscoveredImageReference, type ImageOrigin, type ImageRefDiscovery, type RepoFile,
} from './image-refs.js';

/** Dockerfiles and compose files only (Kubernetes/Helm YAML is a separate, opt-in discovery). */
export function isImageInventoryFile(path: string): boolean {
  if (/\.(md|txt|rst|adoc|html)$/i.test(path)) return false; // docs about a Dockerfile (Dockerfile.md) are not one
  const k = imageRefFileKind(path);
  return k === 'dockerfile' || k === 'compose';
}

/** Image references of the given files (Dockerfile + compose only). Pure. */
export function discoverBaseImages(files: readonly RepoFile[]): ImageRefDiscovery {
  return discoverImageReferences(files.filter((f) => isImageInventoryFile(f.path)), { helmCiValues: false });
}

/** One `oci` asset per (file, reference), sorted by id. */
export function imageAssets(d: ImageRefDiscovery, sbom: Pick<Sbom, 'tenantId' | 'targetId'>): Asset[] {
  const byId = new Map<string, Asset>();
  for (const r of d.references) {
    for (const o of r.origins) {
      if (o.kind !== 'dockerfile-from' && o.kind !== 'compose') continue;
      const purl = imageRefPurl(r);
      const id = assetId(sbom.tenantId, sbom.targetId, o.path, purl);
      if (byId.has(id)) continue;
      const exact = r.tagStatus === 'exact' && o.tagFrom !== 'implicit-latest';
      byId.set(id, {
        id, tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: 'oci', name: r.name,
        version: r.tag ?? r.digest ?? 'latest', versionStatus: exact ? 'exact' : 'unresolved',
        location: { targetId: sbom.targetId, manifestPath: o.path, direct: true, ...(o.stage && isBuildStage(d, r, o) ? { scope: 'build' as const } : {}) },
      });
    }
  }
  return [...byId.values()].sort((a, b) => cmp(a.id, b.id));
}

/** A FROM in a named stage that a later stage copies from or builds on (not the final image): build-only. */
function isBuildStage(_d: ImageRefDiscovery, _r: DiscoveredImageReference, o: ImageOrigin): boolean {
  // The discovery does not record which stage is last; a stage named like a builder is the common, safe signal.
  return /^(build|builder|deps|dependencies|compile|compiler|dev|development|test|tests|ci|base-build|.*-build|.*-builder)$/i.test(o.stage ?? '');
}

/** Canonical references of the exact images, sorted: what "add this image as a target" adds. */
export function imageTargetsOf(d: ImageRefDiscovery): string[] {
  return [...new Set(d.references.filter((r) => r.tagStatus === 'exact').map((r) => r.ref))].sort(cmp);
}

// ---------------------------------------------------------------------------------------------- end of life

/** Date the table below was last checked (vendor release calendars via endoflife.date). */
export const IMAGE_EOL_AS_OF = '2026-11-30';

export interface ImageEolEntry {
  /** Docker Hub official image names (familiar names). */
  images: readonly string[];
  product: string;
  /** Release line as it starts the tag: "12" matches node:12, node:12.22.1-alpine, node:12-bullseye. */
  cycle: string;
  /** End of security support (ISO date). */
  eol: string;
  /** Supported line to move to (as of IMAGE_EOL_AS_OF). */
  successor: string;
}

const line = (images: string, product: string, successor: string, cycles: Record<string, string>): ImageEolEntry[] =>
  Object.entries(cycles).map(([cycle, eol]) => ({ images: images.split(' '), product, cycle, eol, successor }));

/** Small on purpose: the most used official images and the lines people still pin. Codenames count as cycles. */
export const IMAGE_EOL: readonly ImageEolEntry[] = [
  ...line('node', 'Node.js', '24', {
    8: '2019-12-31', 10: '2021-04-30', 11: '2019-06-01', 12: '2022-04-30', 13: '2020-06-01', 14: '2023-04-30', 15: '2021-06-01',
    16: '2023-09-11', 17: '2022-06-01', 18: '2025-04-30', 19: '2023-06-01', 20: '2026-04-30', 21: '2024-06-01', 23: '2025-06-01',
  }),
  ...line('python pypy', 'Python', '3.13', { '2.7': '2020-01-01', '3.5': '2020-09-13', '3.6': '2021-12-23', '3.7': '2023-06-27', '3.8': '2024-10-07', '3.9': '2025-10-31', '3.10': '2026-10-31' }),
  ...line('golang', 'Go', '1.27', { '1.16': '2022-03-15', '1.17': '2022-08-02', '1.18': '2023-02-01', '1.19': '2023-08-08', '1.20': '2024-02-06', '1.21': '2024-08-13', '1.22': '2025-02-11', '1.23': '2025-08-12' }),
  ...line('ruby', 'Ruby', '3.4', { '2.6': '2022-03-31', '2.7': '2023-03-31', '3.0': '2024-04-23', '3.1': '2025-03-26', '3.2': '2026-03-31' }),
  ...line('php', 'PHP', '8.3', { '7.2': '2020-11-30', '7.3': '2021-12-06', '7.4': '2022-11-28', '8.0': '2023-11-26', '8.1': '2025-12-31' }),
  ...line('postgres', 'PostgreSQL', '17', { '9.6': '2021-11-11', 10: '2022-11-10', 11: '2023-11-09', 12: '2024-11-21', 13: '2025-11-13', 14: '2026-11-12' }),
  ...line('mysql', 'MySQL', '8.4', { '5.6': '2021-02-28', '5.7': '2023-10-31', '8.0': '2026-04-30' }),
  ...line('mongo', 'MongoDB', '8.0', { '3.6': '2021-04-30', '4.0': '2022-04-30', '4.2': '2023-04-30', '4.4': '2024-02-29', '5.0': '2024-10-31', '6.0': '2025-07-31' }),
  ...line('debian', 'Debian', 'bookworm', { stretch: '2022-06-30', 9: '2022-06-30', buster: '2024-06-30', 10: '2024-06-30', bullseye: '2026-08-31', 11: '2026-08-31' }),
  ...line('ubuntu', 'Ubuntu', '24.04', { '16.04': '2021-04-30', xenial: '2021-04-30', '18.04': '2023-05-31', bionic: '2023-05-31', '20.04': '2025-05-31', focal: '2025-05-31' }),
  ...line('alpine', 'Alpine Linux', '3.22', { '3.14': '2023-05-01', '3.15': '2023-11-01', '3.16': '2024-05-23', '3.17': '2024-11-22', '3.18': '2025-05-09', '3.19': '2025-11-01', '3.20': '2026-04-01' }),
  ...line('centos', 'CentOS', 'a supported RHEL-compatible image (rockylinux:9, almalinux:9)', { 6: '2020-11-30', 7: '2024-06-30', 8: '2021-12-31' }),
];

export interface EndOfLifeImage {
  /** Image as written in the repository's familiar form, e.g. "node:12-alpine". */
  image: string;
  product: string;
  cycle: string;
  eol: string;
  successor: string;
  /** Files (and lines) naming it, sorted. */
  origins: { path: string; line: number }[];
}

/** The release line a tag starts with, against the table (longest cycle first, so "3.10" wins over "3.1"). */
function eolEntry(name: string, tag: string): ImageEolEntry | undefined {
  const candidates = IMAGE_EOL.filter((e) => e.images.includes(name)).sort((a, b) => b.cycle.length - a.cycle.length);
  return candidates.find((e) => tag === e.cycle || new RegExp(`^v?${e.cycle.replace(/\./g, '\\.')}(?:[.-]|$)`).test(tag));
}

/** Official images whose tag is a release line past end of life on `asOf` (ISO date or timestamp). Sorted. */
export function endOfLifeImages(d: ImageRefDiscovery, asOf: string): EndOfLifeImage[] {
  const day = asOf.slice(0, 10);
  const out: EndOfLifeImage[] = [];
  for (const r of d.references) {
    if (r.tagStatus !== 'exact' || !r.tag || r.registry !== 'docker.io' || !r.repository.startsWith('library/')) continue;
    const e = eolEntry(r.name, r.tag);
    if (!e || e.eol > day) continue;
    const origins = r.origins.filter((o) => o.kind === 'dockerfile-from' || o.kind === 'compose').map((o) => ({ path: o.path, line: o.line }));
    if (!origins.length) continue;
    out.push({ image: `${r.name}:${r.tag}`, product: e.product, cycle: e.cycle, eol: e.eol, successor: e.successor, origins });
  }
  return out.sort((a, b) => cmp(a.image, b.image));
}

/** One coverage-gap line per end-of-life image (the image's packages are not checked, and they get no fixes). */
export function endOfLifeGapLines(eol: readonly EndOfLifeImage[]): string[] {
  return eol.map((e) => {
    const where = e.origins.length === 1 ? e.origins[0]!.path : `${e.origins.length} files: ${e.origins.slice(0, 3).map((o) => o.path).join(', ')}${e.origins.length > 3 ? ', ...' : ''}`;
    return `${where}: base image ${e.image} is end of life (${e.product} ${e.cycle}, security support ended ${e.eol}); its packages get no fixes`;
  }).sort(cmp);
}

/**
 * Dockerfiles and compose files of a checkout, walked with the census's skip directories (so every file the census
 * would name is read: `devenv/blocks/x/build/Dockerfile` included). Files over 1 MiB are skipped. Sorted.
 */
export function collectBaseImageFiles(root: string, excluded?: (rel: string) => boolean): RepoFile[] {
  const out: RepoFile[] = [];
  const walk = (rel: string): void => {
    let entries;
    try { entries = readdirSync(join(root, rel), { withFileTypes: true }).sort((a, b) => cmp(a.name, b.name)); } catch { return; }
    for (const e of entries) {
      const p = rel ? `${rel}/${e.name}` : e.name;
      if (excluded?.(p)) continue;
      if (e.isDirectory()) { if (!DEFAULT_SKIP_DIRS.has(e.name) && !e.name.startsWith('.cvecatcher')) walk(p); continue; }
      if (!e.isFile() || !isImageInventoryFile(p)) continue;
      try {
        if (statSync(join(root, p)).size <= 1024 * 1024) out.push({ path: p, content: readFileSync(join(root, p), 'utf8') });
      } catch { /* unreadable: the census still names it */ }
    }
  };
  walk('');
  return out;
}

/** Adds the checkout's Dockerfile/compose images to the SBOM, plus one gap line per end-of-life image. */
export function applyImageInventory(sbom: Sbom, o: { root: string; excluded?: (rel: string) => boolean }): { sbom: Sbom; discovery: ImageRefDiscovery; endOfLife: EndOfLifeImage[] } {
  const files = collectBaseImageFiles(o.root, o.excluded);
  const discovery = discoverBaseImages(files);
  const assets = imageAssets(discovery, sbom);
  const endOfLife = endOfLifeImages(discovery, sbom.generatedAt || IMAGE_EOL_AS_OF);
  if (!assets.length && !endOfLife.length) return { sbom, discovery, endOfLife };
  const ids = new Set(sbom.components.map((c) => c.id));
  const components = [...sbom.components, ...assets.filter((a) => !ids.has(a.id))].sort((a, b) => cmp(a.id, b.id));
  const gaps = [...new Set([...(sbom.coverageGaps ?? []), ...endOfLifeGapLines(endOfLife)])].sort(cmp);
  return { sbom: { ...sbom, components, ...(gaps.length ? { coverageGaps: gaps } : {}) }, discovery, endOfLife };
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
