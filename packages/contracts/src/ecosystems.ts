/**
 * contracts v0.5: the ONE table of per-ecosystem facts (Wave 6 A).
 *
 * Before this, adding an ecosystem meant editing ~25 tables in 15 files (purl maps, OSV/GHSA names, case rules,
 * Renovate managers, backfill defaults, webhook lists, manifest patterns). A forgotten line was a silent miss: the CLI
 * ran without npm manifest sources until dogfood D8 found it. Everything below is pure data plus pure helpers; every
 * other package reads it. `satisfies Record<Ecosystem, EcosystemInfo>` makes a missing ecosystem a compile error.
 */
import type { Ecosystem } from './domain.js';

export interface EcosystemInfo {
  /** Human label for reports and coverage gaps. */
  label: string;
  /** purl types, canonical first (pkg:<type>/...). Empty = no purl type (generic). */
  purlTypes: readonly string[];
  /**
   * OSV ecosystem names (the part before any ":" release suffix). Language ecosystems have one; OS ecosystems list
   * every distro whose advisories they match (Debian:12 -> deb, with AffectedRange.distro).
   */
  osvNames: readonly string[];
  /** Whether the OSV dump of this ecosystem is a language dump the CLI/worker backfill by default. */
  osvBackfillDefault: boolean;
  /** GitHub Security Advisory ecosystem name (lower case), when GHSA covers it. */
  ghsaName?: string;
  /** How package names compare: PEP 503, case-insensitive, or exactly as written. */
  nameStyle: 'pep503' | 'lower' | 'exact';
  /** Versions written with a leading "v" that compares equal without it (Go modules, Composer tags). */
  stripVersionV: boolean;
  /** OSV ranges are SEMVER for this ecosystem and bounds may be coerced leniently. */
  semverLike: boolean;
  /** Manifest/lockfile names our readers parse (repo-relative path test). */
  manifests?: RegExp;
  /** Of those, the lockfiles read authoritatively (adapter.parseLockfile). */
  lockfiles?: RegExp;
  /** Renovate managers that can bump this ecosystem's dependencies; empty = no Renovate support. */
  renovateManagers: readonly string[];
  /** Registry release webhooks are accepted for this ecosystem (webhook-bridge). */
  registryEvents: boolean;
  /**
   * 1 = inventory, matching and fixes verified on the dogfood corpus; 2 = detection verified, fixes partial or
   * unverified; 3 = named coverage gap only.
   */
  supportTier: 1 | 2 | 3;
}

export const ECOSYSTEM_INFO = {
  npm: {
    label: 'npm', purlTypes: ['npm'], osvNames: ['npm'], osvBackfillDefault: true, ghsaName: 'npm', nameStyle: 'lower', stripVersionV: false,
    semverLike: true,
    manifests: /(^|\/)pnpm-lock\.yaml$/,
    lockfiles: /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|bun\.lockb?|pnpm-lock\.yaml|deno\.lock)$/,
    renovateManagers: ['npm'], registryEvents: true, supportTier: 1,
  },
  pypi: {
    label: 'PyPI', purlTypes: ['pypi'], osvNames: ['PyPI'], osvBackfillDefault: true, ghsaName: 'pip', nameStyle: 'pep503', stripVersionV: false,
    semverLike: false,
    manifests: /(^|\/)(requirements[^/]*\.(txt|in)|requirements\/[^/]+\.(txt|in)|poetry\.lock|Pipfile\.lock|pdm\.lock|uv\.lock)$/i,
    lockfiles: /(^|\/)(poetry\.lock|Pipfile\.lock|pdm\.lock|uv\.lock|pylock(\.[^/.]+)?\.toml)$/,
    renovateManagers: ['pep621', 'pip_requirements', 'pip-compile', 'pip_setup', 'pipenv', 'poetry', 'setup-cfg'], registryEvents: true, supportTier: 1,
  },
  maven: {
    label: 'Maven', purlTypes: ['maven'], osvNames: ['Maven'], osvBackfillDefault: true, ghsaName: 'maven', nameStyle: 'exact', stripVersionV: false,
    semverLike: false,
    manifests: /(^|\/)(pom\.xml|gradle\.lockfile|gradle\/libs\.versions\.toml)$/,
    renovateManagers: ['gradle', 'maven'], registryEvents: true, supportTier: 1,
  },
  go: {
    label: 'Go', purlTypes: ['golang'], osvNames: ['Go'], osvBackfillDefault: true, ghsaName: 'go', nameStyle: 'exact', stripVersionV: true,
    semverLike: false,
    manifests: /(^|\/)go\.mod$/,
    renovateManagers: ['gomod'], registryEvents: true, supportTier: 1,
  },
  oci: {
    label: 'container image', purlTypes: ['oci', 'docker'], osvNames: [], osvBackfillDefault: false, nameStyle: 'exact', stripVersionV: false,
    semverLike: false,
    renovateManagers: ['dockerfile'], registryEvents: true, supportTier: 3, // lowered 2026-11-29: no golden case with findings yet
  },
  cargo: {
    label: 'crates.io', purlTypes: ['cargo'], osvNames: ['crates.io'], osvBackfillDefault: true, ghsaName: 'rust', nameStyle: 'exact', stripVersionV: false,
    semverLike: true,
    manifests: /(^|\/)Cargo\.lock$/,
    renovateManagers: ['cargo'], registryEvents: true, supportTier: 1,
  },
  nuget: {
    label: 'NuGet', purlTypes: ['nuget'], osvNames: ['NuGet'], osvBackfillDefault: true, ghsaName: 'nuget', nameStyle: 'lower', stripVersionV: false,
    semverLike: true,
    manifests: /(^|\/)(packages(\.[^/]+)?\.lock\.json|packages\.config|[^/]+\.(cs|fs|vb)proj|Directory\.Packages\.props)$/i,
    renovateManagers: ['nuget'], registryEvents: true, supportTier: 1,
  },
  rubygems: {
    label: 'RubyGems', purlTypes: ['gem'], osvNames: ['RubyGems'], osvBackfillDefault: true, ghsaName: 'rubygems', nameStyle: 'exact', stripVersionV: false,
    semverLike: false,
    renovateManagers: ['bundler'], registryEvents: true, supportTier: 1,
  },
  composer: {
    label: 'Packagist', purlTypes: ['composer'], osvNames: ['Packagist'], osvBackfillDefault: true, ghsaName: 'composer', nameStyle: 'lower', stripVersionV: true,
    semverLike: false,
    manifests: /(^|\/)composer\.lock$/,
    renovateManagers: ['composer'], registryEvents: true, supportTier: 1,
  },
  hex: {
    label: 'Hex', purlTypes: ['hex'], osvNames: ['Hex'], osvBackfillDefault: true, ghsaName: 'erlang', nameStyle: 'exact', stripVersionV: false,
    semverLike: false,
    manifests: /(^|\/)mix\.lock$/,
    renovateManagers: ['mix'], registryEvents: true, supportTier: 1,
  },
  // OS packages inside images. Matched per distro release; fixed by a base-image bump, not a package manager.
  deb: {
    label: 'Debian/Ubuntu packages', purlTypes: ['deb'], osvNames: ['Debian', 'Ubuntu'], osvBackfillDefault: false, nameStyle: 'exact', stripVersionV: false,
    semverLike: false, renovateManagers: [], registryEvents: false, supportTier: 2,
  },
  apk: {
    label: 'Alpine packages', purlTypes: ['apk'], osvNames: ['Alpine'], osvBackfillDefault: false, nameStyle: 'exact', stripVersionV: false,
    semverLike: false, renovateManagers: [], registryEvents: false, supportTier: 2,
  },
  rpm: {
    label: 'RPM packages', purlTypes: ['rpm'], osvNames: ['Red Hat', 'Rocky Linux', 'AlmaLinux'], osvBackfillDefault: false, nameStyle: 'exact', stripVersionV: false,
    semverLike: false, renovateManagers: [], registryEvents: false, supportTier: 2,
  },
  // Wave 5 (WP-49..52): detection verified on the dogfood repos; fixes have no Renovate path (hackage, cran) or edit
  // only the manifest (pub, swift).
  hackage: {
    label: 'Hackage', purlTypes: ['hackage'], osvNames: ['Hackage'], osvBackfillDefault: true, nameStyle: 'exact', stripVersionV: false,
    semverLike: false,
    manifests: /(^|\/)(cabal\.project(\.[^/]+)?\.freeze|stack\.yaml\.lock|[^/]+\.cabal)$/,
    // Renovate's haskell-cabal manager edits .cabal ranges only, never a freeze/stack lock: no automatic fix.
    renovateManagers: [], registryEvents: false, supportTier: 3, // lowered 2026-11-29: no golden case with findings yet
  },
  cran: {
    label: 'CRAN', purlTypes: ['cran'], osvNames: ['CRAN'], osvBackfillDefault: true, nameStyle: 'exact', stripVersionV: false,
    semverLike: false,
    manifests: /(^|\/)(renv\.lock|DESCRIPTION|packrat\/packrat\.lock)$/,
    lockfiles: /(^|\/)renv\.lock$/,
    renovateManagers: [], registryEvents: false, supportTier: 2,
  },
  pub: {
    label: 'Pub', purlTypes: ['pub'], osvNames: ['Pub'], osvBackfillDefault: true, ghsaName: 'pub', nameStyle: 'exact', stripVersionV: false,
    semverLike: false,
    lockfiles: /(^|\/)pubspec\.lock$/,
    renovateManagers: ['pub'], registryEvents: false, supportTier: 3, // lowered 2026-11-29: no golden case with findings yet
  },
  swift: {
    label: 'SwiftPM', purlTypes: ['swift'], osvNames: ['SwiftURL'], osvBackfillDefault: true, ghsaName: 'swift', nameStyle: 'exact', stripVersionV: false,
    semverLike: false,
    manifests: /(^|\/)Package\.resolved$/,
    lockfiles: /(^|\/)Package\.resolved$/,
    renovateManagers: ['swift'], registryEvents: false, supportTier: 3, // lowered 2026-11-29: no golden case with findings yet
  },
  generic: {
    label: 'generic', purlTypes: [], osvNames: [], osvBackfillDefault: false, nameStyle: 'exact', stripVersionV: false,
    semverLike: false, renovateManagers: [], registryEvents: false, supportTier: 3,
  },
} as const satisfies Record<Ecosystem, EcosystemInfo>;

/** Every ecosystem, in table order (deterministic). */
export const ECOSYSTEMS: readonly Ecosystem[] = Object.keys(ECOSYSTEM_INFO) as Ecosystem[];

export function ecosystemInfo(e: Ecosystem): EcosystemInfo {
  return ECOSYSTEM_INFO[e];
}

const BY_PURL_TYPE: ReadonlyMap<string, Ecosystem> = new Map(
  ECOSYSTEMS.flatMap((e) => ECOSYSTEM_INFO[e].purlTypes.map((t) => [t, e] as const)),
);
/** Ecosystem of a purl type (case-insensitive); undefined for github, generic, unknown types. */
export function ecosystemOfPurlType(type: string): Ecosystem | undefined {
  return BY_PURL_TYPE.get(type.toLowerCase());
}
/** Canonical purl type of an ecosystem; undefined when it has none. */
export function purlTypeOf(e: Ecosystem): string | undefined {
  return ECOSYSTEM_INFO[e].purlTypes[0];
}

const BY_OSV_NAME: ReadonlyMap<string, Ecosystem> = new Map(
  ECOSYSTEMS.flatMap((e) => ECOSYSTEM_INFO[e].osvNames.map((n) => [n, e] as const)),
);
/** Ecosystem of an OSV ecosystem string ("Debian:12" -> deb); undefined when unsupported. */
export function ecosystemOfOsvName(osvEcosystem: string): Ecosystem | undefined {
  return BY_OSV_NAME.get(osvEcosystem.split(':')[0] ?? '');
}
/** The OSV dump name of a language ecosystem (OS ecosystems have several; see osvNames). */
export function osvNameOf(e: Ecosystem): string | undefined {
  const names = ECOSYSTEM_INFO[e].osvNames;
  return names.length === 1 ? names[0] : undefined;
}
/** OSV dumps imported by default (language ecosystems), in table order. */
export const DEFAULT_OSV_BACKFILL: readonly string[] = ECOSYSTEMS.filter((e) => ECOSYSTEM_INFO[e].osvBackfillDefault).map((e) => ECOSYSTEM_INFO[e].osvNames[0]!);

const BY_GHSA: ReadonlyMap<string, Ecosystem> = new Map(
  ECOSYSTEMS.flatMap((e) => { const g = (ECOSYSTEM_INFO[e] as EcosystemInfo).ghsaName; return g ? [[g, e] as const] : []; }),
);
export function ecosystemOfGhsaName(name: string): Ecosystem | undefined {
  return BY_GHSA.get(name.toLowerCase());
}

/** PEP 503 normalised name. */
export function pep503(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}
/** The comparison form of a package name in this ecosystem (both sides of any name match go through this). */
export function normalizeEcosystemName(e: Ecosystem, name: string): string {
  const style = ECOSYSTEM_INFO[e].nameStyle;
  return style === 'pep503' ? pep503(name) : style === 'lower' ? name.toLowerCase() : name;
}
/** The comparison form of a version string (drops a leading "v" where the ecosystem treats it as decoration). */
export function normalizeEcosystemVersion(e: Ecosystem, version: string): string {
  return ECOSYSTEM_INFO[e].stripVersionV ? version.replace(/^v/, '') : version;
}

/**
 * contracts v0.6: key of the package -> targets index (SbomRepository.targetsUsing): "<ecosystem>:<normalised name>".
 * CPE assets and CPE advisories use cpePackageKey.
 */
export function packageKeyString(ecosystem: Ecosystem, name: string): string {
  return `${ecosystem}:${normalizeEcosystemName(ecosystem, name)}`;
}
/** contracts v0.6: index key of a CPE product: "cpe:<vendor>:<product>", lower-cased. */
export function cpePackageKey(vendor: string, product: string): string {
  return `cpe:${vendor.toLowerCase()}:${product.toLowerCase()}`;
}

