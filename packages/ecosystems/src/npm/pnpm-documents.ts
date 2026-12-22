/**
 * pnpm-lock.yaml documents. pnpm >= 11 writes TWO YAML documents into one lockfile:
 *   1. the "env lockfile": pnpm's own self-install lock (`importers['.'].packageManagerDependencies` / `configDependencies`,
 *      packages `pnpm` and `@pnpm/exe.*`);
 *   2. the project lockfile (`settings`, `importers` with dependencies, `packages`, `snapshots`, `catalogs`).
 * Older pnpm writes only the second. A single-document parser throws on the first `---` separator, which disabled every
 * pnpm workspace's direct flags (dogfood round 2: grafana, vscode, woocommerce).
 */
import { parseAllDocuments } from 'yaml';
import { isRecord } from './http.js';
import { ManifestParseError } from './errors.js';
import { assertYamlDepth } from './yaml-guard.js';

/** Importer fields that only exist in the env document (pnpm tooling, not project dependencies). */
const ENV_IMPORTER_FIELDS: ReadonlySet<string> = new Set(['configDependencies', 'packageManagerDependencies']);

export interface PnpmDocuments {
  /** The project lockfile (documents merged in order when there are several; empty when there is none). */
  project: Record<string, unknown>;
  /** pnpm's self-install / config-dependency documents: tooling, never project dependencies. */
  env: Record<string, unknown>[];
}

/** True when every importer holds only pnpm tooling fields (and at least one such field exists). */
export function isEnvDocument(doc: Record<string, unknown>): boolean {
  if (!isRecord(doc.importers)) return false;
  let tooling = false;
  for (const imp of Object.values(doc.importers)) {
    if (!isRecord(imp)) continue;
    for (const k of Object.keys(imp)) {
      if (ENV_IMPORTER_FIELDS.has(k)) tooling = true;
      else if (k !== 'specifiers') return false;
    }
  }
  return tooling;
}

/** Splits a pnpm-lock.yaml into its project document and env documents. Throws ManifestParseError on invalid YAML. */
export function parsePnpmDocuments(lockPath: string, content: string): PnpmDocuments {
  assertYamlDepth(content, (reason) => new ManifestParseError(lockPath, reason));
  const docs: Record<string, unknown>[] = [];
  for (const d of parseAllDocuments(content)) {
    // parseAllDocuments returns an EmptyStream (no documents) for empty input.
    if (!('errors' in d)) continue;
    if (d.errors.length) throw new ManifestParseError(lockPath, `invalid YAML: ${d.errors[0]!.message.split('\n')[0]}`);
    let v: unknown;
    try {
      v = d.toJS({ maxAliasCount: 0 });
    } catch (e) {
      throw new ManifestParseError(lockPath, `invalid YAML: ${e instanceof Error ? e.message.split('\n')[0] : 'unknown'}`);
    }
    if (v === null || v === undefined) continue;
    if (!isRecord(v)) throw new ManifestParseError(lockPath, 'not a pnpm lockfile');
    docs.push(v);
  }
  const env = docs.filter(isEnvDocument);
  const projects = docs.filter((d) => !isEnvDocument(d));
  if (!projects.length) return { project: {}, env };
  if (projects.length === 1) return { project: projects[0]!, env };
  // Several project documents (not written by pnpm today): merge the maps, the first document wins per key.
  const project: Record<string, unknown> = {};
  for (const d of projects) {
    for (const [k, v] of Object.entries(d)) {
      const prev = project[k];
      project[k] = isRecord(prev) && isRecord(v) ? { ...v, ...prev } : prev ?? v;
    }
  }
  return { project, env };
}

/**
 * pnpm catalogs: an importer specifier `catalog:` / `catalog:<name>` stands for the range in the lockfile's
 * `catalogs.<name|default>.<package>.specifier`. Returns the input unchanged when it is not a catalog reference or the
 * catalog entry is missing.
 */
export function resolveCatalogSpecifier(doc: Record<string, unknown>, name: string, specifier: string): string {
  const m = /^catalog:(.*)$/.exec(specifier.trim());
  if (!m) return specifier;
  const catalogs = isRecord(doc.catalogs) ? doc.catalogs : {};
  const catalog = catalogs[m[1]!.trim() || 'default'];
  const entry = isRecord(catalog) ? catalog[name] : undefined;
  return isRecord(entry) && typeof entry.specifier === 'string' ? entry.specifier : specifier;
}
