/**
 * syft JSON (`syft scan -o syft-json`) -> Sbom, for container images (WP-46, contracts v0.4).
 *
 * Why syft-json and not syft's CycloneDX (dogfood container-images, a test scan of container-images):
 *  - OS packages need the image's os-release (`distro`) to be matched at all: Debian 11/12/13 advisories differ, so
 *    every deb/apk/rpm asset carries `Asset.distro` (the release its distro's advisories are keyed by);
 *  - the source package (Debian `glibc` for `libc6`, Alpine origin, source RPM) is in the purl `upstream=` qualifier,
 *    which the matcher uses because distro advisories name source packages;
 *  - the manifest digest is in `source.metadata.manifestDigest` even when the image was scanned BY TAG; syft's
 *    CycloneDX only has it when the input already was a digest (bug 3: sourceRevision was "nginx:1.25.3");
 *  - syft's Go metadata names the main module, so `UNKNOWN` / `(devel)` / pseudo versions of the binary's own module
 *    become `versionStatus: 'unresolved'` instead of exact versions (bug 7).
 * Pure and deterministic, except `SyftImageSource`, which runs syft through the injected CommandRunner.
 */
import { assetId, type Asset, type Clock, type CommandRunner, type Distro, type Ecosystem, type InventorySource, type Sbom, type Target, type TenantContext, type TenantId } from '@cvecatcher/contracts';
import { componentSetHash, isNonRegistry, sbomId } from './cyclonedx.js';
import { ecosystemFromPurlType, packageNameFromPurl, parsePurl } from './purl.js';
import { SbomGenerationError } from './sources.js';
import { SYFT_VERSION } from './versions.js';

// ---------------------------------------------------------------- syft JSON (the subset we read)
export interface SyftLocation {
  path?: string;
  layerID?: string;
  accessPath?: string;
}

export interface SyftArtifact {
  id?: string;
  name?: string;
  version?: string;
  type?: string;
  foundBy?: string;
  locations?: SyftLocation[];
  language?: string;
  purl?: string;
  cpes?: (string | { cpe?: string; source?: string })[];
  metadataType?: string;
  metadata?: Record<string, unknown>;
}

export interface SyftDistroJson {
  id?: string;
  versionID?: string;
  versionCodename?: string;
  name?: string;
  prettyName?: string;
  idLike?: string[];
}

export interface SyftJson {
  artifacts?: SyftArtifact[];
  artifactRelationships?: { parent?: string; child?: string; type?: string }[];
  source?: {
    type?: string;
    name?: string;
    version?: string;
    metadata?: { userInput?: string; imageID?: string; manifestDigest?: string; repoDigests?: string[]; architecture?: string; os?: string; tags?: string[] };
  };
  distro?: SyftDistroJson;
  descriptor?: { name?: string; version?: string };
}

export function parseSyftJson(text: string): SyftJson {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new SbomGenerationError('syft', 'Invalid syft JSON: not JSON');
  }
  if (typeof doc !== 'object' || doc === null || Array.isArray(doc) || !Array.isArray((doc as SyftJson).artifacts)) {
    throw new SbomGenerationError('syft', 'Invalid syft JSON: no artifacts array');
  }
  return doc as SyftJson;
}

// ---------------------------------------------------------------- distro
const OS_PURL_TYPES: Readonly<Record<string, Ecosystem>> = { deb: 'deb', apk: 'apk', rpm: 'rpm' };

/** Distros whose advisories the advisory plane imports (OSV: Debian, Ubuntu, Alpine, Red Hat, Rocky Linux, AlmaLinux). */
export const SUPPORTED_DISTROS: readonly string[] = ['almalinux', 'alpine', 'debian', 'rhel', 'rocky', 'ubuntu'];

const MAJOR_ONLY = new Set(['debian', 'rhel', 'rocky', 'almalinux', 'centos', 'ol', 'amzn']);
const MAJOR_MINOR = new Set(['alpine', 'ubuntu']);
const DISTRO_ALIASES: Readonly<Record<string, string>> = { redhat: 'rhel', 'red hat': 'rhel', 'rocky linux': 'rocky', alma: 'almalinux' };

/**
 * contracts v0.4 Distro from an os-release ID and VERSION_ID: the release the distro's advisories are keyed by
 * (debian "12.5" -> "12", alpine "3.18.3" -> "3.18", ubuntu "22.04", rhel/rocky/almalinux "9.3" -> "9").
 * Identical to the matcher's and the advisory plane's normalisation (see the contract-change request).
 */
export function normalizeDistro(id: string, versionId: string): Distro {
  const lower = id.trim().toLowerCase();
  const name = DISTRO_ALIASES[lower] ?? lower;
  const v = versionId.trim().toLowerCase().replace(/^v(?=\d)/, '');
  const nums = /^\d+(?:\.\d+)*/.exec(v)?.[0]?.split('.') ?? [];
  if (MAJOR_ONLY.has(name) && nums.length) return { name, version: nums[0]! };
  if (MAJOR_MINOR.has(name) && nums.length >= 2) return { name, version: `${nums[0]}.${nums[1]}` };
  return { name, version: v };
}

/** The image's distro from syft's os-release section; null when syft found none or it has no VERSION_ID (sid, edge). */
export function syftDistro(doc: SyftJson): Distro | null {
  const id = doc.distro?.id?.trim();
  const v = doc.distro?.versionID?.trim();
  if (!id || !v) return null;
  return normalizeDistro(id, v);
}

/** purl `distro=` qualifier ("debian-12.5", "alpine-3.18.3", "rhel-9.3"), as a fallback for artifacts. */
export function distroFromQualifier(value: string | undefined): Distro | null {
  const m = /^([a-z][a-z0-9_]*?)-(v?\d[\w.]*)$/i.exec(value?.trim() ?? '');
  return m ? normalizeDistro(m[1]!, m[2]!) : null;
}

// ---------------------------------------------------------------- versions
const UNKNOWN_VERSIONS = new Set(['', 'unknown', '(devel)', 'devel', '0.0.0-unknown', 'none', 'null']);
const GO_PSEUDO = /^v?0\.0\.0-(?:\d{14}-[0-9a-f]{12}|\d{14}|.*\+incompatible)?/i;

const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);

/**
 * `unresolved` when the version is not a release the package's advisories can be compared with (dogfood: 45 false
 * positives risked):
 *  - syft's placeholders: `UNKNOWN` (go `cmd/*`, gosu), `(devel)`, `0.0.0-unknown`;
 *  - the Go binary's own main module (`metadata.mainModule`) at a pseudo version (`v0.0.0-<date>-<sha>`): a local
 *    build, not the tagged release;
 *  - a Maven coordinate syft guessed from a jar file name (no pom.properties, groupId == artifactId), e.g. a Debian
 *    `libintl.jar` -> `pkg:maven/libintl/libintl@0.21`;
 *  - git / URL sources (purl vcs_url / download_url).
 */
export function syftVersionStatus(a: SyftArtifact, version: string): 'exact' | 'unresolved' {
  const v = version.trim();
  if (UNKNOWN_VERSIONS.has(v.toLowerCase())) return 'unresolved';
  if (isNonRegistry(a.purl)) return 'unresolved';
  const md = a.metadata ?? {};
  const purl = a.purl ? parsePurl(a.purl) : null;
  if (purl?.type === 'golang') {
    const main = str(md['mainModule']);
    const name = purl.namespace ? `${purl.namespace}/${purl.name}` : purl.name;
    if (main && main === name && (GO_PSEUDO.test(v) || v === '(devel)')) return 'unresolved';
  }
  if (purl?.type === 'maven' && purl.namespace === purl.name && !md['pomProperties'] && !md['pomProject']) return 'unresolved';
  return 'exact';
}

/**
 * The purl version (what the CycloneDX path used: syft's artifact version can differ, e.g. Go stdlib "go1.21.0" vs
 * purl "1.21.0"), else the artifact version; for rpm with the epoch syft keeps in metadata (`1:3.0.7-27.el9`).
 */
export function syftVersion(a: SyftArtifact): string {
  const purlVersion = a.purl ? parsePurl(a.purl)?.version : undefined;
  const v = (purlVersion || a.version || '').trim();
  if (a.type === 'rpm' || a.purl?.startsWith('pkg:rpm/')) {
    const md = a.metadata ?? {};
    const epoch = typeof md['epoch'] === 'number' ? String(md['epoch']) : str(md['epoch']);
    if (epoch && epoch !== '0' && !v.includes(':')) return `${epoch}:${v}`;
  }
  return v;
}

// ---------------------------------------------------------------- image identity
const DIGEST = /^sha256:[0-9a-f]{64}$/;

/** The image's manifest digest: `source.metadata.manifestDigest`, else the digest of the first repo digest. */
export function syftImageDigest(doc: SyftJson): string | null {
  const md = doc.source?.metadata;
  const d = md?.manifestDigest?.toLowerCase();
  if (d && DIGEST.test(d)) return d;
  for (const rd of md?.repoDigests ?? []) {
    const m = /@(sha256:[0-9a-f]{64})$/i.exec(rd);
    if (m) return m[1]!.toLowerCase();
  }
  const v = doc.source?.version?.toLowerCase();
  return v && DIGEST.test(v) ? v : null;
}

// ---------------------------------------------------------------- conversion
export interface SyftJsonToSbomOptions {
  tenantId: TenantId;
  targetId: string;
  /** ISO-8601 UTC, from the injected Clock. */
  generatedAt: string;
  /** Used when syft reports no digest (e.g. a directory scan). */
  imageRef?: string;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function manifestPathOf(a: SyftArtifact): string | undefined {
  const p = a.locations?.find((l) => l?.path)?.path;
  if (!p) return undefined;
  const n = p.replace(/\\/g, '/').replace(/^(\.\/)+/, '').replace(/^\/+/, '');
  return n || undefined;
}

function firstCpe(a: SyftArtifact): string | undefined {
  for (const c of a.cpes ?? []) {
    const v = typeof c === 'string' ? c : c?.cpe;
    if (v && v.startsWith('cpe:2.3:')) return v;
  }
  return undefined;
}

function qualifier(purl: string, key: string): string | undefined {
  const q = purl.indexOf('?');
  if (q < 0) return undefined;
  for (const kv of purl.slice(q + 1).split('#')[0]!.split('&')) {
    const eq = kv.indexOf('=');
    if (eq > 0 && kv.slice(0, eq).toLowerCase() === key) {
      try { return decodeURIComponent(kv.slice(eq + 1)); } catch { return undefined; }
    }
  }
  return undefined;
}

export interface SyftConversion {
  sbom: Sbom;
  /** Counts for logs and tests: OS packages per "ecosystem distro", skipped artifacts by reason. */
  stats: { os: Record<string, number>; withoutPurl: number; unmappedPurlTypes: Record<string, number>; unresolved: number };
}

/**
 * Converts a syft JSON document to an Sbom. One asset per (purl, first location). OS packages (deb/apk/rpm) get
 * `ecosystem` and `distro` (the image's os-release; the purl `distro=` qualifier as fallback) and keep syft's purl,
 * whose `upstream=` qualifier names the source package. Language packages are mapped as the CycloneDX path maps them.
 * `coverageGaps` names what will not be checked: artifacts without a purl, purl types without an ecosystem
 * (`pkg:generic` runtime binaries...), and OS packages of a distro without an advisory source or release.
 */
export function syftJsonToSbomWithStats(doc: SyftJson, opts: SyftJsonToSbomOptions): SyftConversion {
  const imageDistro = syftDistro(doc);
  const dependencyOf = new Set((doc.artifactRelationships ?? []).filter((r) => r?.type === 'dependency-of' && r.parent).map((r) => r.parent!));
  const byId = new Map<string, Asset>();
  const stats: SyftConversion['stats'] = { os: {}, withoutPurl: 0, unmappedPurlTypes: {}, unresolved: 0 };
  const unmappedExamples = new Map<string, Set<string>>();
  const osUnchecked = new Map<string, number>();

  for (const a of doc.artifacts ?? []) {
    const purlStr = a?.purl?.trim();
    const purl = purlStr ? parsePurl(purlStr) : null;
    if (!purlStr || !purl) {
      stats.withoutPurl++;
      continue;
    }
    const type = purl.type.toLowerCase();
    const os = OS_PURL_TYPES[type];
    const eco = os ?? ecosystemFromPurlType(type);
    const name = packageNameFromPurl(purl);
    const version = syftVersion(a);
    if (!eco) {
      stats.unmappedPurlTypes[type] = (stats.unmappedPurlTypes[type] ?? 0) + 1;
      const ex = unmappedExamples.get(type) ?? new Set<string>();
      ex.add(version ? `${name}@${version}` : name);
      unmappedExamples.set(type, ex);
    }
    const manifestPath = manifestPathOf(a);
    const id = assetId(opts.tenantId, opts.targetId, manifestPath, purlStr);
    if (byId.has(id)) continue;
    const asset: Asset = {
      id, tenantId: opts.tenantId, kind: 'package', name, version,
      location: { targetId: opts.targetId, direct: !(a.id && dependencyOf.has(a.id)) },
      purl: purlStr,
    };
    if (eco) asset.ecosystem = eco;
    if (manifestPath) asset.location.manifestPath = manifestPath;
    if (os) {
      const distro = imageDistro ?? distroFromQualifier(qualifier(purlStr, 'distro'));
      if (distro) asset.distro = distro;
      const label = `${os} ${distro ? `${distro.name} ${distro.version}` : '(unknown distro)'}`;
      stats.os[label] = (stats.os[label] ?? 0) + 1;
      if (!distro || !distro.version || !SUPPORTED_DISTROS.includes(distro.name)) osUnchecked.set(label, (osUnchecked.get(label) ?? 0) + 1);
    } else {
      const cpe = firstCpe(a);
      if (cpe) asset.cpe = cpe;
    }
    const status = syftVersionStatus(a, version);
    if (status !== 'exact') {
      asset.versionStatus = status;
      stats.unresolved++;
    }
    byId.set(id, asset);
  }

  const components = [...byId.values()].sort(
    (x, y) => cmp(x.purl ?? '', y.purl ?? '') || cmp(x.location.manifestPath ?? '', y.location.manifestPath ?? '') || cmp(x.id, y.id),
  );
  const gaps: string[] = [];
  for (const [label, n] of [...osUnchecked.entries()].sort(([x], [y]) => cmp(x, y))) {
    gaps.push(`${n} ${label} OS packages were not checked: no advisory source for this distro release`);
  }
  for (const [type, n] of Object.entries(stats.unmappedPurlTypes).sort(([x], [y]) => cmp(x, y))) {
    const ex = [...(unmappedExamples.get(type) ?? [])].sort(cmp).slice(0, 4).join(', ');
    gaps.push(`${n} pkg:${type} components were not checked (no advisory source for this package type), e.g. ${ex}`);
  }
  if (stats.withoutPurl) gaps.push(`${stats.withoutPurl} image files syft found without a package identity (no purl) were not checked`);

  const sourceRevision = syftImageDigest(doc) ?? opts.imageRef ?? 'unknown';
  const sbom: Sbom = {
    id: sbomId({ tenantId: opts.tenantId, targetId: opts.targetId, sourceRevision, generatedAt: opts.generatedAt, componentHash: componentSetHash(components) }),
    tenantId: opts.tenantId,
    targetId: opts.targetId,
    format: 'cyclonedx-1.6',
    generatedAt: opts.generatedAt,
    generator: { name: 'syft', version: doc.descriptor?.version?.trim() || SYFT_VERSION },
    sourceRevision,
    components,
  };
  if (gaps.length) sbom.coverageGaps = gaps;
  return { sbom, stats };
}

export function syftJsonToSbom(doc: SyftJson, opts: SyftJsonToSbomOptions): Sbom {
  return syftJsonToSbomWithStats(doc, opts).sbom;
}

// ---------------------------------------------------------------- source
export const DEFAULT_IMAGE_PLATFORM = 'linux/amd64';
const PLATFORM = /^[a-z0-9]+\/[a-z0-9_]+(?:\/[a-z0-9]+)?$/;
const IMAGE_REF = /^[a-z0-9][a-z0-9._\-/:@]*$/i;

/**
 * syft arguments for an image: straight from the registry (no Docker daemon), syft-json on stdout, and an explicit
 * platform so an arm64 worker inventories the same image an amd64 cluster runs (bug 3).
 */
export function syftImageArgs(imageRef: string, platform: string = DEFAULT_IMAGE_PLATFORM): string[] {
  if (!IMAGE_REF.test(imageRef) || imageRef.startsWith('-')) throw new SbomGenerationError('syft', 'invalid image reference');
  if (!PLATFORM.test(platform)) throw new SbomGenerationError('syft', 'invalid platform');
  return ['scan', `registry:${imageRef}`, '--platform', platform, '--output', 'syft-json', '--quiet'];
}

export interface SyftImageSourceDeps {
  runner: CommandRunner;
  clock: Clock;
  bin?: string;
  timeoutMs?: number;
  /** OCI platform to inventory (default linux/amd64). */
  platform?: string;
}

/**
 * InventorySource for `kind: 'image'` targets based on syft JSON. Replaces SyftOciSource's CycloneDX path (see the
 * PR's "Integrator wiring"): same key, same `registry:` pull, plus OS packages with distro, the manifest digest as
 * sourceRevision for tag refs, `--platform`, and coverage gaps for what cannot be checked.
 */
export class SyftImageSource implements InventorySource {
  readonly key = 'syft-oci' as const;
  constructor(private readonly deps: SyftImageSourceDeps) {}

  supports(target: Target): boolean {
    return target.kind === 'image';
  }

  async generateSbom(ctx: TenantContext, target: Target): Promise<Sbom> {
    if (!this.supports(target)) throw new Error(`syft-oci does not support target kind ${target.kind}`);
    const args = syftImageArgs(target.ref, this.deps.platform ?? DEFAULT_IMAGE_PLATFORM);
    const log = ctx.logger.child({ target_id: target.id, source: this.key });
    const generatedAt = this.deps.clock.now().toISOString();
    const res = await this.deps.runner.run({
      bin: this.deps.bin ?? 'syft',
      args,
      env: { SYFT_CHECK_FOR_APP_UPDATE: 'false' },
      timeoutMs: this.deps.timeoutMs ?? 15 * 60_000,
    });
    if (res.exitCode !== 0) {
      log.warn('syft exited non-zero', { exit_code: res.exitCode });
      throw new SbomGenerationError('syft', `exit code ${res.exitCode}`, res.exitCode);
    }
    const { sbom, stats } = syftJsonToSbomWithStats(parseSyftJson(res.stdout), { tenantId: ctx.tenantId, targetId: target.id, generatedAt, imageRef: target.ref });
    log.info('sbom generated', {
      sbom_id: sbom.id, components: sbom.components.length, os_packages: stats.os, unresolved: stats.unresolved,
      without_purl: stats.withoutPurl, coverage_gaps: sbom.coverageGaps?.length ?? 0, digest_known: DIGEST.test(sbom.sourceRevision),
    });
    return sbom;
  }
}
