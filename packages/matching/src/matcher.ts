import { canonicalJson } from '@cvecatcher/contracts';
import type {
  Advisory, AffectedRange, Asset, CpeMatcher, Distro, Ecosystem, Logger, MatchCandidate, Matcher, Sbom, VersionScheme,
} from '@cvecatcher/contracts';
import { cpeAttributeValue, DefaultCpeMatcher, parseCpe, withVersionIfAny } from './cpe.js';
import { normalizePackageName, parsePurl, purlEcosystem, samePackage } from './purl.js';
import { GenericVersionScheme } from './schemes/generic.js';
import { createSchemeRegistry, type SchemeRegistry } from './schemes/registry.js';
import { evaluateAffected, type RangeIssue } from './ranges.js';
import { assumedGoToolchainVersion, matchConfidence, type MatchConfidenceLabel } from './confidence.js';
import { assetGitRef, evaluateGitAffected, hasGitRanges, type GitCommitOracle, type GitRef } from './git-ranges.js';

export interface DefaultMatcherOptions {
  schemes?: SchemeRegistry;
  cpe?: CpeMatcher;
  /** Version scheme for CPE-identified assets. Defaults to the generic scheme. */
  cpeVersionScheme?: VersionScheme;
  /** Receives skipped / invalid-input diagnostics. Never receives secrets: only ids, names and versions. */
  logger?: Logger;
  /**
   * What to do when an advisory range cannot be decided for an asset's version because a bound is unreadable
   *. 'match' (default): emit the candidate (conservative: no silent false negative) and report it.
   * 'report': do not emit it, only report it in `MatchReport.undecided` and the log.
   */
  undecided?: 'match' | 'report';
  /**
   * WP-130 gap (b): match Go stdlib components whose version is only a `go` directive's minimum (inventory
   * versionStatus 'range', no `toolchain` line) at that minimum, labelled 'assumed-toolchain' in `MatchReport.confidence`.
   * Off by default until the CLI and worker opt in (integrator wiring); off = skipped as before.
   */
  assumeGoToolchain?: boolean;
  /**
   * WP-130 gap (c): OSV GIT ranges for components pinned to a commit (`assetGitRef`). `oracle` supplies commit-graph
   * knowledge (see GitCommitOracle); `undecided` ('report' by default) decides whether a commit the data cannot place
   * is matched. `false` turns commit matching off.
   */
  git?: false | { oracle?: GitCommitOracle; undecided?: 'match' | 'report' };
}

/** A (asset, advisory, affected entry) whose range could not be decided for the asset's version. */
export interface UndecidedMatch {
  assetId: string;
  advisoryId: string;
  affectedIndex: number;
  /** The unreadable bound values. */
  values: string[];
  /** Whether a candidate was emitted for it (DefaultMatcherOptions.undecided). */
  matched: boolean;
}

/** An advisory bound that needed coercion or could not be read, for an affected entry that was evaluated. */
export interface AdvisoryRangeIssue extends RangeIssue {
  advisoryId: string;
  affectedIndex: number;
}

/**
 * Coverage side of a match run: what the matcher could not decide or had to interpret. Shown to users so an
 * advisory with unusual data is never mistaken for "not affected". All arrays are sorted; identical input gives
 * byte-identical output.
 */
export interface MatchReport {
  undecided: UndecidedMatch[];
  rangeIssues: AdvisoryRangeIssue[];
  invalidAssetVersions: { assetId: string; version: string; scheme: string }[];
  /**
   * OS packages (deb/apk/rpm) that could not be matched because their distro release is unknown (no
   * Asset.distro and no purl `distro=` qualifier). Sorted asset ids; absent when empty.
   */
  osWithoutDistro?: string[];
  /**
   * Confidence labels of the non-exact candidates (see confidence.ts), sorted by (assetId, advisoryId).
   * A candidate absent here is 'exact'. Absent when every candidate is exact.
   */
  confidence?: MatchConfidenceLabel[];
  /**
   * WP-130 gap (c): (component, advisory) pairs whose GIT range could not be decided for the component's commit (no
   * commit-graph knowledge), with whether a candidate was emitted. Sorted; absent when empty.
   */
  gitUndecided?: { assetId: string; advisoryId: string; affectedIndex: number; repo: string; matched: boolean }[];
  /** Counts by RangeIssue kind over `rangeIssues`, plus `undecided`. */
  counts: { coerced: number; coercedLossy: number; unparseable: number; orphanCloser: number; undecided: number };
}

export interface MatchResult {
  candidates: MatchCandidate[];
  report: MatchReport;
}

const NOOP_LOGGER: Logger = { debug() {}, info() {}, warn() {}, error() {}, child() { return NOOP_LOGGER; } };

const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Stable total order; ties on id fall back to the canonical JSON so duplicate ids never depend on input order. */
function byIdThenContent<T extends { id: string }>(items: readonly T[]): T[] {
  const keyCache = new Map<T, string>();
  const key = (x: T) => {
    let k = keyCache.get(x);
    if (k === undefined) { k = canonicalJson(x); keyCache.set(x, k); }
    return k;
  };
  return [...items].sort((a, b) => cmpStr(a.id, b.id) || cmpStr(key(a), key(b)));
}

/**
 * Pure advisory matcher.
 *
 * For every (asset, advisory, affected[i]) the package identity is established by, in order:
 *   1. purl: both sides have a purl and type/namespace/name agree (version, qualifiers and subpath are ignored);
 *   2. name+ecosystem: same ecosystem and the same (ecosystem-normalized) package name;
 *   3. cpe: the asset has a CPE and it matches the affected CPE pattern (ANY/NA semantics, see DefaultCpeMatcher).
 * The first that identifies the package decides `matchedBy`; then the version must be affected:
 *   - purl / name+ecosystem: the ecosystem's VersionScheme.isAffected (OSV semantics);
 *   - cpe: if the pattern's version attribute is concrete, the CPE match already compared it; when the affected entry
 *     also has ranges/versions they must match too (generic scheme). If the pattern's version is ANY/NA and there are
 *     no ranges or versions, every version is affected (NVD configuration semantics).
 * Version ranges are evaluated tolerantly (`evaluateAffected`, WP-33): non-canonical bounds are coerced ("13.0" ->
 * "13.0.0"), malformed event sequences are paired as intended, and a range that still cannot be decided is matched
 * (or only reported, see `undecided`) and always listed in `MatchReport.undecided` - never silently "not affected".
 * Invalid asset versions and unknown ecosystems never match; they are logged (deduplicated per call) and reported.
 * Withdrawn advisories never match. One candidate per (asset, advisory) - the first matching affected entry - sorted by (asset.id, advisoryId).
 *
 * OS packages (ecosystem deb / apk / rpm, contracts v0.4, WP-46) are matched ONLY against affected entries of the same
 * ecosystem and the same distro release (`Asset.distro` equals `AffectedRange.distro`; the asset's purl `distro=`
 * qualifier is the fallback), never by CPE or upstream version: distros backport fixes, so upstream ranges are wrong for
 * them. Distro advisories are keyed by SOURCE package (Debian `glibc`, not `libc6`): the asset matches by its binary
 * name or by its source name (purl `upstream=` qualifier as syft writes it), and a source-name match compares the
 * source version when the qualifier carries one (binNMU `+bN` rebuilds), like grype.
 */
export class DefaultMatcher implements Matcher {
  private readonly schemes: SchemeRegistry;
  private readonly cpe: CpeMatcher;
  private readonly cpeScheme: VersionScheme;
  private readonly logger: Logger;
  private readonly undecided: 'match' | 'report';
  private readonly assumeGoToolchain: boolean;
  private readonly git: false | { oracle: GitCommitOracle; undecided: 'match' | 'report' };

  constructor(opts: DefaultMatcherOptions = {}) {
    this.schemes = opts.schemes ?? createSchemeRegistry();
    this.cpe = opts.cpe ?? new DefaultCpeMatcher();
    this.cpeScheme = opts.cpeVersionScheme ?? new GenericVersionScheme();
    this.logger = opts.logger ?? NOOP_LOGGER;
    this.undecided = opts.undecided ?? 'match';
    this.assumeGoToolchain = opts.assumeGoToolchain === true;
    this.git = opts.git === false ? false : { oracle: opts.git?.oracle ?? {}, undecided: opts.git?.undecided ?? 'report' };
  }

  match(sbom: Sbom, advisories: Advisory[]): MatchCandidate[] {
    return this.matchWithReport(sbom, advisories).candidates;
  }

  /** Same candidates as `match`, plus the coverage report (undecided ranges, coerced / unreadable bounds). */
  matchWithReport(sbom: Sbom, advisories: Advisory[]): MatchResult {
    const warned = new Set<string>();
    const warn = (msg: string, fields: Record<string, string | number>) => {
      const k = `${msg}\u0000${canonicalJson(fields)}`;
      if (warned.has(k)) return;
      warned.add(k);
      this.logger.warn(msg, fields);
    };

    const ctx: EvalContext = { warn, undecided: [], issues: new Map(), invalid: new Map(), osWithoutDistro: new Set(), gitUndecided: [] };

    const assets = byIdThenContent(sbom.components);
    const advs = byIdThenContent(advisories).filter((a) => !a.withdrawn);
    const seen = new Set<string>();
    const out: MatchCandidate[] = [];

    for (const original of assets) {
      // WP-130 (c): a component pinned to a commit is matched by GIT ranges, whatever its version status.
      const gitRef = this.git ? assetGitRef(original) : null;
      if (gitRef) this.matchGit(sbom.tenantId, original, gitRef, advs, seen, out, ctx);
      // WP-130 (b): Go stdlib from a bare `go` directive, matched at that minimum when the caller opted in.
      const assumed = this.assumeGoToolchain ? assumedGoToolchainVersion(original) : null;
      // The candidate keeps the original asset (versionStatus 'range'), which is what labels it 'assumed-toolchain'.
      const asset = original;
      // contracts v0.3: a bound or unresolved version is not what runs; matching it would guess. Surface, don't match.
      if (asset.versionStatus && asset.versionStatus !== 'exact' && assumed === null) {
        if (!gitRef) warn('matching: skipped asset without an exact version', { assetId: asset.id, versionStatus: asset.versionStatus });
        continue;
      }
      const assetPurl = asset.purl ? parsePurl(asset.purl) : null;
      if (asset.purl && !assetPurl) warn('matching: unparseable asset purl', { assetId: asset.id });
      const assetEco: Ecosystem | undefined = asset.ecosystem ?? (assetPurl ? purlEcosystem(assetPurl) : undefined);
      // an asset CPE with version ANY takes the asset's version, so concrete-version patterns can match it
      const effectiveCpe = asset.cpe ? withVersionIfAny(asset.cpe, asset.version) : null;
      const assetCpe = effectiveCpe ? parseCpe(effectiveCpe) : null;
      if (asset.cpe && !assetCpe) warn('matching: unparseable asset cpe', { assetId: asset.id });
      const os = assetEco !== undefined && isOsEcosystem(assetEco) ? osContext(asset) : null;
      if (os && !os.distro) {
        ctx.osWithoutDistro.add(asset.id);
        warn('matching: OS package without distro release, not matched', { assetId: asset.id, ecosystem: assetEco! });
        continue;
      }

      for (const adv of advs) {
        adv.affected.forEach((aff, i) => {
          // One candidate per (asset, advisory): since contracts v0.3 an advisory can carry several overlapping ranges
          // for the same package (one per source record); the first matching range is reported.
          const key = `${asset.id}\u0000${adv.id}`;
          if (seen.has(key)) return;
          if (os || isOsEntry(aff)) {
            // OS packages: same ecosystem, same distro release, binary or source name; nothing else.
            if (!os || aff.ecosystem !== assetEco || !aff.distro) return;
            const hit = identifyOs(os, assetPurl, aff);
            if (!hit || !sameDistro(os.distro!, aff.distro) || !this.versionAffected(asset, assetEco, hit.by, aff, adv.id, i, null, ctx, hit.version)) return;
            seen.add(key);
            out.push({ tenantId: sbom.tenantId, advisoryId: adv.id, asset, matchedBy: hit.by, affectedIndex: i });
            return;
          }
          const by = this.identify(asset, assetPurl, assetEco, effectiveCpe, aff);
          if (!by) return;
          if (!this.versionAffected(asset, assetEco, by, aff, adv.id, i, assetCpe ? cpeAttributeValue(assetCpe, 'version') : null, ctx, assumed ?? undefined)) return;
          seen.add(key);
          out.push({ tenantId: sbom.tenantId, advisoryId: adv.id, asset, matchedBy: by, affectedIndex: i });
        });
      }
    }
    const candidates = out.sort((a, b) => cmpStr(a.asset.id, b.asset.id) || cmpStr(a.advisoryId, b.advisoryId) || a.affectedIndex - b.affectedIndex);
    const report = buildReport(ctx);
    const advById = new Map(advs.map((a) => [a.id, a]));
    const labels: MatchConfidenceLabel[] = [];
    for (const c of candidates) {
      const l = matchConfidence(c, advById.get(c.advisoryId)!);
      if (l.confidence !== 'exact') labels.push({ assetId: c.asset.id, advisoryId: c.advisoryId, confidence: l.confidence, detail: l.detail ?? '' });
    }
    if (labels.length) report.confidence = labels;
    const c = report.counts;
    if (c.undecided + c.unparseable + c.coercedLossy + c.coerced + c.orphanCloser > 0) {
      this.logger.info('matching: advisory range coverage', { ...c, invalidAssetVersions: report.invalidAssetVersions.length });
    }
    return { candidates, report };
  }

  /** WP-130 (c): GIT ranges of every advisory for a commit-pinned component. */
  private matchGit(tenantId: string, asset: Asset, ref: GitRef, advs: readonly Advisory[], seen: Set<string>, out: MatchCandidate[], ctx: EvalContext): void {
    if (!this.git) return;
    const git = this.git;
    for (const adv of advs) {
      const key = `${asset.id}\u0000${adv.id}`;
      if (seen.has(key)) continue;
      let undecidedAt = -1;
      for (let i = 0; i < adv.affected.length; i++) {
        const aff = adv.affected[i]!;
        if (!hasGitRanges(aff)) continue;
        const ev = evaluateGitAffected(ref, aff, [adv.id, ...adv.aliases], git.oracle);
        if (!ev) continue;
        if (ev.verdict === 'affected') {
          seen.add(key);
          out.push({ tenantId, advisoryId: adv.id, asset, matchedBy: 'purl', affectedIndex: i });
          undecidedAt = -1;
          break;
        }
        if (ev.verdict === 'unknown' && undecidedAt < 0) undecidedAt = i;
      }
      if (undecidedAt >= 0) {
        const matched = git.undecided === 'match';
        ctx.gitUndecided.push({ assetId: asset.id, advisoryId: adv.id, affectedIndex: undecidedAt, repo: ref.repo, matched });
        ctx.warn('matching: GIT range undecided for commit', { assetId: asset.id, advisoryId: adv.id, matched: String(matched) });
        if (matched) {
          seen.add(key);
          out.push({ tenantId, advisoryId: adv.id, asset, matchedBy: 'purl', affectedIndex: undecidedAt });
        }
      }
    }
  }

  private identify(
    asset: Asset, assetPurl: ReturnType<typeof parsePurl>, assetEco: Ecosystem | undefined, assetCpe: string | null,
    aff: AffectedRange,
  ): MatchCandidate['matchedBy'] | null {
    if (assetPurl && aff.purl) {
      const p = parsePurl(aff.purl);
      if (p && samePackage(assetPurl, p)) return 'purl';
    }
    if (assetEco && aff.ecosystem === assetEco && aff.packageName !== undefined) {
      const assetName = packageNameOf(asset, assetPurl, assetEco);
      if (assetName !== null && normalizePackageName(assetEco, assetName) === normalizePackageName(assetEco, aff.packageName)) {
        return 'name+ecosystem';
      }
    }
    if (assetCpe && aff.cpe && this.cpe.matches(assetCpe, aff.cpe)) return 'cpe';
    return null;
  }

  private versionAffected(
    asset: Asset, assetEco: Ecosystem | undefined, by: MatchCandidate['matchedBy'], aff: AffectedRange, advisoryId: string,
    affectedIndex: number, cpeVersion: string | null, ctx: EvalContext, versionOverride?: string,
  ): boolean {
    let scheme: VersionScheme;
    let version = versionOverride ?? asset.version;
    if (by === 'cpe') {
      scheme = this.cpeScheme;
      if (cpeVersion !== null) version = cpeVersion;
      const hasRanges = aff.ranges.some((r) => r.type !== 'GIT') || (aff.versions?.length ?? 0) > 0;
      if (!hasRanges) return true; // the CPE match (including its version attribute) is the whole check
    } else {
      if (!assetEco || !this.schemes.has(assetEco)) {
        ctx.warn('matching: no version scheme for ecosystem', { assetId: asset.id, ecosystem: assetEco ?? 'unknown' });
        return false;
      }
      scheme = this.schemes.get(assetEco);
      if (!version) {
        const pv = asset.purl ? parsePurl(asset.purl)?.version : null;
        if (pv) version = pv;
      }
    }
    const schemeName = by === 'cpe' ? 'generic' : (assetEco ?? 'unknown');
    if (!scheme.isValid(version)) {
      ctx.warn('matching: invalid asset version', { assetId: asset.id, name: asset.name, version, scheme: schemeName });
      ctx.invalid.set(`${asset.id}\u0000${version}\u0000${schemeName}`, { assetId: asset.id, version, scheme: schemeName });
      return false;
    }
    // Tolerant evaluation first; it uses only the scheme's ordering, plus its lenient coerceBound if any.
    const ev = evaluateAffected(scheme, version, aff);
    for (const issue of ev.issues) {
      const k = `${advisoryId}\u0000${affectedIndex}\u0000${issue.rangeIndex}\u0000${issue.kind}\u0000${issue.event}\u0000${issue.value}`;
      if (ctx.issues.has(k)) continue;
      ctx.issues.set(k, { advisoryId, affectedIndex, ...issue });
      if (issue.kind === 'coerced') continue; // routine normalisation ("13.0" -> "13.0.0"), counted in the summary
      ctx.warn(`matching: advisory range ${issue.kind}`, {
        advisoryId, affectedIndex, rangeIndex: issue.rangeIndex, event: issue.event, value: issue.value, normalized: issue.normalized ?? '',
      });
    }
    if (ev.verdict === 'affected') return true;
    if (ev.verdict === 'unknown') {
      const values = [...new Set(ev.issues.filter((x) => x.kind === 'unparseable').map((x) => x.value))].sort(cmpStr);
      const matched = this.undecided === 'match';
      ctx.undecided.push({ assetId: asset.id, advisoryId, affectedIndex, values, matched });
      ctx.warn('matching: advisory range undecided for asset version', { advisoryId, assetId: asset.id, version, values: values.join(' '), matched: String(matched) });
      return matched;
    }
    // A scheme may know more than OSV ordering (ecosystem-specific semantics in a scheme of another WP): honour a yes.
    try {
      return scheme.isAffected(version, aff);
    } catch {
      return false; // the tolerant evaluation above already decided and reported this entry
    }
  }
}

interface EvalContext {
  warn: (msg: string, fields: Record<string, string | number>) => void;
  undecided: UndecidedMatch[];
  issues: Map<string, AdvisoryRangeIssue>;
  invalid: Map<string, MatchReport['invalidAssetVersions'][number]>;
  osWithoutDistro: Set<string>;
  gitUndecided: NonNullable<MatchReport['gitUndecided']>;
}

function buildReport(ctx: EvalContext): MatchReport {
  const undecided = [...ctx.undecided].sort((a, b) => cmpStr(a.assetId, b.assetId) || cmpStr(a.advisoryId, b.advisoryId) || a.affectedIndex - b.affectedIndex);
  const rangeIssues = [...ctx.issues.values()].sort((a, b) =>
    cmpStr(a.advisoryId, b.advisoryId) || a.affectedIndex - b.affectedIndex || a.rangeIndex - b.rangeIndex
    || cmpStr(a.kind, b.kind) || cmpStr(a.event, b.event) || cmpStr(a.value, b.value));
  const invalidAssetVersions = [...ctx.invalid.values()].sort((a, b) => cmpStr(a.assetId, b.assetId) || cmpStr(a.version, b.version) || cmpStr(a.scheme, b.scheme));
  const n = (k: RangeIssue['kind']) => rangeIssues.filter((x) => x.kind === k).length;
  const osWithoutDistro = [...ctx.osWithoutDistro].sort(cmpStr);
  const gitUndecided = [...ctx.gitUndecided].sort((a, b) => cmpStr(a.assetId, b.assetId) || cmpStr(a.advisoryId, b.advisoryId));
  return {
    undecided, rangeIssues, invalidAssetVersions,
    ...(osWithoutDistro.length ? { osWithoutDistro } : {}),
    ...(gitUndecided.length ? { gitUndecided } : {}),
    counts: { coerced: n('coerced'), coercedLossy: n('coerced-lossy'), unparseable: n('unparseable'), orphanCloser: n('orphan-closer'), undecided: undecided.length },
  };
}

/** The package name as the advisory names it: Maven uses "group:artifact", Go the module path. */
function packageNameOf(asset: Asset, purl: ReturnType<typeof parsePurl>, eco: Ecosystem): string | null {
  if (asset.name) {
    if (eco === 'maven' && !asset.name.includes(':') && purl?.namespace) return `${purl.namespace}:${purl.name}`;
    return asset.name;
  }
  if (!purl) return null;
  if (eco === 'maven') return purl.namespace ? `${purl.namespace}:${purl.name}` : purl.name;
  if (eco === 'npm' || eco === 'go' || eco === 'swift') return purl.namespace ? `${purl.namespace}/${purl.name}` : purl.name;
  return purl.name;
}

// ---------------------------------------------------------------- OS packages (WP-46, contracts v0.4)
const OS_ECOSYSTEMS: ReadonlySet<Ecosystem> = new Set<Ecosystem>(['deb', 'apk', 'rpm']);

export function isOsEcosystem(e: Ecosystem): boolean {
  return OS_ECOSYSTEMS.has(e);
}

const isOsEntry = (aff: AffectedRange) => aff.distro !== undefined || (aff.ecosystem !== undefined && OS_ECOSYSTEMS.has(aff.ecosystem));

/** Distro families whose advisories are keyed by the MAJOR release (Debian "12", RHEL/Rocky/Alma "9"). */
const MAJOR_ONLY = new Set(['debian', 'rhel', 'rocky', 'almalinux', 'centos', 'ol', 'amzn']);
/** Distro families keyed by MAJOR.MINOR (Alpine "3.20", Ubuntu "22.04"). */
const MAJOR_MINOR = new Set(['alpine', 'ubuntu']);
/** SUSE families keyed by MAJOR.MINOR (OSV "SUSE:Linux Enterprise Server 15 SP6" -> sles 15.6). */
const SUSE_MAJOR_MINOR = new Set(['sles', 'opensuse-leap']);
/** Rolling distributions (OSV "Wolfi", "Chainguard", "openSUSE:Tumbleweed"): one advisory stream, release "rolling". */
const ROLLING = new Set(['wolfi', 'chainguard', 'opensuse-tumbleweed']);
const DISTRO_ALIASES: Readonly<Record<string, string>> = { redhat: 'rhel', 'red hat': 'rhel', rocky_linux: 'rocky', 'rocky linux': 'rocky', alma: 'almalinux' };

/**
 * The release a distro's advisories are keyed by, from an os-release style version: debian "12.5" -> "12",
 * alpine "v3.18.3" -> "3.18", ubuntu "22.04" -> "22.04", rhel "9.3" -> "9". Names are lower-cased os-release IDs.
 * Kept identical to the inventory (syft.ts) and advisory-plane (OSV map) normalisation; see the contract-change request
 * to move it into contracts.
 */
export function normalizeDistro(d: Distro): Distro {
  const lower = d.name.trim().toLowerCase();
  const name = DISTRO_ALIASES[lower] ?? lower;
  const v = d.version.trim().toLowerCase().replace(/^v(?=\d)/, '');
  const nums = /^\d+(?:\.\d+)*/.exec(v)?.[0]?.split('.') ?? [];
  if (MAJOR_ONLY.has(name) && nums.length) return { name, version: nums[0]! };
  if (MAJOR_MINOR.has(name) && nums.length >= 2) return { name, version: `${nums[0]}.${nums[1]}` };
  // SLES / openSUSE Leap are keyed by MAJOR.MINOR ("15" alone = 15 SP0); rolling distributions by one stream.
  if (SUSE_MAJOR_MINOR.has(name) && nums.length) return { name, version: `${nums[0]}.${nums[1] ?? '0'}` };
  if (ROLLING.has(name)) return { name, version: 'rolling' };
  return { name, version: v };
}

export function sameDistro(a: Distro, b: Distro): boolean {
  const x = normalizeDistro(a);
  const y = normalizeDistro(b);
  return x.name === y.name && x.version === y.version && x.version !== '';
}

/** purl qualifiers, decoded ("pkg:deb/debian/libc6@2.36?arch=amd64&upstream=glibc" -> {arch, upstream}). */
export function purlQualifiers(purl: string): Map<string, string> {
  const out = new Map<string, string>();
  const q = purl.indexOf('?');
  if (q < 0) return out;
  for (const kv of purl.slice(q + 1).split('#')[0]!.split('&')) {
    const eq = kv.indexOf('=');
    if (eq <= 0) continue;
    try {
      out.set(kv.slice(0, eq).toLowerCase(), decodeURIComponent(kv.slice(eq + 1)));
    } catch {
      /* malformed escape: ignore the qualifier */
    }
  }
  return out;
}

/** purl `distro=` qualifier as syft writes it: "debian-12.5", "alpine-3.18.3", "ubuntu-22.04", "rhel-9.3". */
export function distroFromQualifier(value: string): Distro | null {
  // Names may contain "-" (opensuse-leap-15.6); the lazy name stops at the first "-<digit>".
  const m = /^([a-z][a-z0-9_-]*?)-(v?\d[\w.]*)$/i.exec(value.trim());
  return m ? normalizeDistro({ name: m[1]!, version: m[2]! }) : null;
}

interface OsContext {
  distro: Distro | null;
  /** [name, version] pairs the asset answers to: the binary package first, then its source package. */
  names: { name: string; version: string; by: 'name+ecosystem' }[];
}

/**
 * The source package of an OS package from the purl `upstream=` qualifier (syft):
 *  - deb: "glibc" or "brotli@1.0.9-2" (source version differs from the binary's, binNMU);
 *  - apk: the origin package, "openssl";
 *  - rpm: the source RPM file, "openssl-3.0.7-27.el9.src.rpm" (name-version-release).
 */
export function osSourcePackage(ecosystem: Ecosystem, upstream: string, epoch?: string): { name: string; version?: string } | null {
  const u = upstream.trim();
  if (!u) return null;
  if (ecosystem === 'rpm') {
    const m = /^(.+)-([^-]+)-([^-]+)\.(?:no)?src\.rpm$/.exec(u);
    if (!m) return { name: u };
    return { name: m[1]!, version: `${epoch && epoch !== '0' ? `${epoch}:` : ''}${m[2]}-${m[3]}` };
  }
  const at = u.indexOf('@');
  if (at > 0) return { name: u.slice(0, at), version: u.slice(at + 1) };
  return { name: u };
}

function osContext(asset: Asset): OsContext {
  const eco = asset.ecosystem!;
  const q = asset.purl ? purlQualifiers(asset.purl) : new Map<string, string>();
  const qd = q.get('distro');
  const distro = asset.distro ? normalizeDistro(asset.distro) : qd ? distroFromQualifier(qd) : null;
  const purlName = asset.purl ? parsePurlName(asset.purl) : null;
  const binName = asset.name || purlName || '';
  let version = asset.version || (asset.purl ? parsePurl(asset.purl)?.version ?? '' : '');
  // rpm purls carry the epoch as a qualifier; the EVR needs it ("1:3.0.7-27.el9").
  const epoch = q.get('epoch');
  if (eco === 'rpm' && epoch && epoch !== '0' && !version.includes(':')) version = `${epoch}:${version}`;
  const names: OsContext['names'] = [];
  if (binName) names.push({ name: binName, version, by: 'name+ecosystem' });
  const up = q.get('upstream');
  const parsedSrc = up ? osSourcePackage(eco, up, epoch) : null;
  const src = parsedSrc && isKernelHeaders(binName, parsedSrc.name) ? null : parsedSrc;
  if (src && src.name !== binName) names.push({ name: src.name, version: src.version ?? version, by: 'name+ecosystem' });
  else if (src?.version && src.version !== version) names.push({ name: src.name, version: src.version, by: 'name+ecosystem' });
  return { distro, names };
}

/**
 * Kernel headers packages (Debian/Ubuntu `linux-libc-dev`, `linux-headers-*`, RPM `kernel-headers`) are built from the
 * kernel source package but ship only userspace headers: a kernel CVE does not make an image that contains them
 * vulnerable (the kernel is the host's). Their source-name identity is dropped, as grype's default ignore rules do;
 * an advisory naming the headers package itself still matches. Dogfood: 1,923 kernel CVEs per Debian 12 image.
 */
export function isKernelHeaders(binary: string, source: string): boolean {
  return /^(?:linux-libc-dev|linux(?:-[\w.+]+)?-headers(?:-[\w.+-]+)?|kernel-headers)$/.test(binary) && /^(?:linux|kernel)(?:-[\w.+-]+)?$/.test(source);
}

function parsePurlName(purl: string): string | null {
  return parsePurl(purl)?.name ?? null;
}

/** Name first (distro records always name the package; cheap), the purl only for entries without a name. */
function identifyOs(os: OsContext, assetPurl: ReturnType<typeof parsePurl>, aff: AffectedRange): { by: MatchCandidate['matchedBy']; version: string } | null {
  if (aff.packageName !== undefined) {
    for (const n of os.names) if (n.name === aff.packageName) return { by: n.by, version: n.version };
    return null;
  }
  if (assetPurl && aff.purl && os.names[0]) {
    const p = parsePurl(aff.purl);
    if (p && samePackage(assetPurl, p)) return { by: 'purl', version: os.names[0].version };
  }
  return null;
}
