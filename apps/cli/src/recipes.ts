/**
 * WP-125:
 * the CLI and the free public scan attach the FixRecipe (file, line, command, files that change) to every fix they
 * find, with Watch's own pure builder (products/watch `buildFixRecipe`, WP-122), never a copy of it.
 *
 * Where the asset says where it is declared (AssetLocation.declaredIn: a direct dependency attributed to a lockfile,
 * or inherited from a parent manifest), the builder is given that manifest and line, so the recipe points at the file
 * a person edits (a workspace member's package.json, a Cargo member crate, the .csproj next to packages.lock.json) and
 * finds the lockfile next to or above it, as it does for any manifest. A recipe is a presentation aid: a builder error
 * leaves the fix without one, never fails the scan.
 */
import * as watch from '@cvecatcher/watch';
import type { Asset, EcosystemAdapter, Ecosystem, FixCandidate, FixRecipe } from '@cvecatcher/contracts';

/** The shape of products/watch `buildFixRecipe` (RecipeInput -> FixRecipe | undefined). */
export type RecipeBuilder = (input: {
  asset: Asset;
  fix: FixCandidate;
  adapter?: EcosystemAdapter | null;
  read?: (path: string) => Promise<string | null>;
  files?: ReadonlySet<string>;
}) => Promise<FixRecipe | undefined>;

/**
 * Watch's builder, read from its package barrel. TODO: `products/watch/src/remediation/index.ts`
 * must export `buildFixRecipe` (one line; products/watch is WP-124's path this wave). Until it does this is undefined
 * and fixes carry no recipe (the report cards then derive the command from the ecosystem, as before).
 */
export const watchRecipeBuilder: RecipeBuilder | undefined = (watch as unknown as { buildFixRecipe?: RecipeBuilder }).buildFixRecipe;

/** The asset as the recipe builder should see it: a direct dependency at the manifest line that declares it. */
export function recipeAsset(a: Asset): Asset {
  const d = a.location.declaredIn;
  if (!a.location.direct || !d?.path || a.location.line !== undefined) return a;
  return { ...a, location: { ...a.location, manifestPath: d.path, ...(d.line ? { line: d.line } : {}) } };
}

export interface AttachRecipesInput {
  assets: readonly Asset[];
  /** Same order as `assets`; null = no fix. Fixes that already carry a recipe are kept. */
  fixes: (FixCandidate | null)[];
  adapters: Partial<Record<Ecosystem, EcosystemAdapter>>;
  /** Reads a repository file (null = missing). */
  read: (path: string) => Promise<string | null>;
  /** Repository files known to exist (manifests and lockfiles of the SBOM). */
  files: ReadonlySet<string>;
  build?: RecipeBuilder;
  log?: (message: string) => void;
}

/** Fills `fixes[i].recipe` in place; returns how many fixes got one. One build per (asset, fix), however many advisories. */
export async function attachRecipes(i: AttachRecipesInput): Promise<number> {
  const build = i.build ?? watchRecipeBuilder;
  if (!build) return 0;
  const done = new Map<string, Promise<FixRecipe | undefined>>();
  let n = 0;
  for (let k = 0; k < i.fixes.length; k++) {
    const fix = i.fixes[k];
    const asset = i.assets[k];
    if (!fix || !asset || fix.recipe) continue;
    const a = recipeAsset(asset);
    const key = JSON.stringify([a.ecosystem, a.location.manifestPath, a.location.line, a.name, a.version, a.location.direct, fix.targetVersion, fix.withinConstraint, fix.parent?.name, fix.parent?.targetVersion]);
    let p = done.get(key);
    if (!p) {
      const adapter = a.ecosystem ? i.adapters[a.ecosystem] ?? null : null;
      p = build({ asset: a, fix, adapter, read: i.read, files: i.files }).catch((e: unknown) => {
        i.log?.(`  fix recipe skipped for ${a.name}@${a.version}: ${e instanceof Error ? e.name : 'error'}`);
        return undefined;
      });
      done.set(key, p);
    }
    const recipe = await p;
    if (recipe) { i.fixes[k] = { ...fix, recipe }; n++; }
  }
  return n;
}

/** Files the recipe builder may look up: every manifest/lockfile path of the SBOM and every declaredIn path. */
export function knownFiles(assets: readonly Asset[]): Set<string> {
  const out = new Set<string>();
  for (const a of assets) {
    if (a.location.manifestPath) out.add(a.location.manifestPath);
    if (a.location.declaredIn?.path) out.add(a.location.declaredIn.path);
  }
  return out;
}
