import { FactoryRegistry } from '@cvecatcher/contracts';
import type { Ecosystem, VersionScheme } from '@cvecatcher/contracts';
import { CargoVersionScheme } from './cargo.js';
import { ComposerVersionScheme } from './composer.js';
import { GenericVersionScheme } from './generic.js';
import { HexVersionScheme } from './hex.js';
import { RubyGemsVersionScheme } from './rubygems.js';
import { GoVersionScheme } from './go.js';
import { MavenVersionScheme } from './maven.js';
import { NuGetVersionScheme } from './nuget.js';
import { ApkVersionScheme } from './apk.js';
import { DebVersionScheme } from './deb.js';
import { RpmVersionScheme } from './rpm.js';
import { CranVersionScheme } from './cran.js';
import { HackageVersionScheme } from './hackage.js';
import { PubVersionScheme } from './pub.js';
import { SwiftVersionScheme } from './swift.js';
import { NpmVersionScheme } from './npm.js';
import { PypiVersionScheme } from './pypi.js';

/** Kept for compatibility: since contracts v0.2 `VersionScheme` itself extends `Keyed<Ecosystem>`. */
export type KeyedVersionScheme = VersionScheme;
export type SchemeRegistry = FactoryRegistry<Ecosystem, KeyedVersionScheme>;

export interface SchemeRegistryOptions {
  /**
   * Register the generic scheme for ecosystems without a dedicated one (cargo, nuget, rubygems, oci).
   * Off by default: the generic ordering is an approximation (e.g. RubyGems treats every letter as a pre-release),
   * and a wrong order is worse than an explicit "no scheme" log line. Turn on to trade precision for recall.
   */
  genericFallback?: boolean;
}

export function createSchemeRegistry(opts: SchemeRegistryOptions = {}): SchemeRegistry {
  const reg = new FactoryRegistry<Ecosystem, KeyedVersionScheme>('VersionScheme');
  reg.register(new NpmVersionScheme());
  reg.register(new PypiVersionScheme());
  reg.register(new MavenVersionScheme());
  reg.register(new GoVersionScheme());
  // Wave 4 (WP-34..38): dedicated schemes replace the generic fallback for these ecosystems.
  reg.register(new CargoVersionScheme());
  reg.register(new RubyGemsVersionScheme());
  reg.register(new ComposerVersionScheme());
  reg.register(new HexVersionScheme());
  reg.register(new NuGetVersionScheme());
  // OS packages in images, matched per distro release (Asset.distro / AffectedRange.distro).
  reg.register(new DebVersionScheme());
  reg.register(new ApkVersionScheme());
  reg.register(new RpmVersionScheme());
  // Wave 5 (WP-49..52). Never via the generic fallback: their orderings differ from SemVer.
  reg.register(new HackageVersionScheme());
  reg.register(new CranVersionScheme());
  reg.register(new PubVersionScheme());
  reg.register(new SwiftVersionScheme());
  if (opts.genericFallback) {
    for (const e of ['oci', 'generic'] as const) reg.register(new GenericVersionScheme(e));
  }
  return reg;
}
