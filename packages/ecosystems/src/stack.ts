// Wave 6 (A/B): every ecosystem adapter built in ONE place, for the CLI and the worker alike. Before this the two kept
// hand-written lists that drifted (dogfood D8: the CLI had no npm/RubyGems manifest readers for two waves).
import type { Ecosystem, EcosystemAdapter, HttpClient, Logger, VersionScheme } from '@cvecatcher/contracts';
import { CargoAdapter } from './cargo/index.js';
import { ComposerAdapter } from './composer/index.js';
import { CranAdapter } from './cran/index.js';
import { GoAdapter } from './go/index.js';
import { HackageAdapter } from './hackage/index.js';
import { HexAdapter } from './hex/index.js';
import { MavenAdapter } from './maven/index.js';
import { NpmAdapter } from './npm/index.js';
import { NuGetAdapter } from './nuget/index.js';
import { OciAdapter } from './oci/index.js';
import { PubAdapter } from './pub/index.js';
import { PypiAdapter } from './pypi/index.js';
import { RubyGemsAdapter } from './rubygems/index.js';
import { SwiftAdapter } from './swift/index.js';
import { WHERE_TO_FIX, type WhereToFixMethods } from './where/index.js';

/** Ecosystems with a registry adapter. OS packages (deb/apk/rpm) are fixed by base-image bumps; generic has none. */
export type AdapterEcosystem = Exclude<Ecosystem, 'deb' | 'apk' | 'rpm' | 'generic'>;

interface AdapterDeps {
  http: HttpClient;
  scheme: VersionScheme;
  logger?: Logger;
}

const FACTORIES = {
  npm: (d: AdapterDeps) => new NpmAdapter(d.http, d.scheme, d.logger ? { logger: d.logger } : {}),
  pypi: (d: AdapterDeps) => new PypiAdapter(d.http, d.scheme, d.logger ? { logger: d.logger } : {}),
  maven: (d: AdapterDeps) => new MavenAdapter(d),
  go: (d: AdapterDeps) => new GoAdapter(d),
  oci: (d: AdapterDeps) => new OciAdapter(d),
  cargo: (d: AdapterDeps) => new CargoAdapter(d),
  nuget: (d: AdapterDeps) => new NuGetAdapter(d),
  rubygems: (d: AdapterDeps) => new RubyGemsAdapter(d),
  composer: (d: AdapterDeps) => new ComposerAdapter(d),
  hex: (d: AdapterDeps) => new HexAdapter(d),
  hackage: (d: AdapterDeps) => new HackageAdapter(d),
  cran: (d: AdapterDeps) => new CranAdapter(d),
  pub: (d: AdapterDeps) => new PubAdapter(d),
  swift: (d: AdapterDeps) => new SwiftAdapter(d),
} satisfies Record<AdapterEcosystem, (d: AdapterDeps) => EcosystemAdapter>;

/** Ecosystems createEcosystemAdapters builds, in a fixed order. */
export const ADAPTER_ECOSYSTEMS: readonly AdapterEcosystem[] = Object.keys(FACTORIES) as AdapterEcosystem[];

/**
 * One adapter per ecosystem that has one. `scheme(e)` supplies the version scheme (the worker passes its registry with
 * a generic fallback; the CLI passes the strict scheme registry).
 */
export function createEcosystemAdapters(o: { http: HttpClient; scheme: (e: AdapterEcosystem) => VersionScheme; logger?: Logger }): Record<AdapterEcosystem, EcosystemAdapter & WhereToFixMethods> {
  const out = {} as Record<AdapterEcosystem, EcosystemAdapter & WhereToFixMethods>;
  for (const e of ADAPTER_ECOSYSTEMS) {
    out[e] = withWhereToFix(FACTORIES[e]({ http: o.http, scheme: o.scheme(e), ...(o.logger ? { logger: o.logger } : {}) }));
  }
  return out;
}

/**
 * Adds the optional "where to fix" methods (declarationLines, dependencyChains, declaringManifests) to an
 * adapter instance. Inventory (manifestSourcesFrom) and Watch (FixRecipe) find them structurally, so every app that
 * builds its adapters here gets manifest lines, chains and recipes without other wiring.
 */
export function withWhereToFix<A extends EcosystemAdapter>(adapter: A): A & WhereToFixMethods {
  return Object.assign(adapter, WHERE_TO_FIX);
}
// Re-exported here because the package barrel is integrator-owned.
export {
  WHERE_TO_FIX, chainsFromGraph, declarationLines, declaringManifests, lockfileChains, MAX_CHAINS,
  declarationCandidates, mixLockGraph, nugetLockGraph, pubspecLines, packageSwiftLines,
  type ChainGraph, type DeclarationLines, type PackageChains, type WhereToFixMethods,
} from './where/index.js';
