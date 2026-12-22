import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { bodyText, RegistryResponseError, selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import {
  hackageManifestKind, isHackagePackageName, parseCabalFile, parseCabalFreeze, parseStackLock, readCabalFile, resolveCabalProject,
  type CabalManifestOptions, type HaskellProjectFiles,
} from './manifest.js';

/** The public Hackage server. Read-only endpoints, no token. */
export const HACKAGE_URL = 'https://hackage.haskell.org';
/** A generic User-Agent, with no user or tenant data. */
export const HACKAGE_USER_AGENT = 'cvecatcher-registry-client (hackage)';
/** Release notes are capped: the classifier needs the recent entries, not a 20-year changelog. */
export const RELEASE_NOTES_MAX_CHARS = 64 * 1024;

export interface HackageAdapterOptions {
  http: HttpClient;
  /** The hackage VersionScheme (HackageVersionScheme from @cvecatcher/matching). */
  scheme: VersionScheme;
  logger?: Logger;
  /** Base URL of Hackage or a mirror that serves the same `/package/...` API. */
  baseUrl?: string;
  timeoutMs?: number;
  /** Local package names of the project (see CabalManifestOptions.localPackages). */
  localPackages?: readonly string[];
}

const VERSION_RE = /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))*$/;

/**
 * Parses `GET /package/<name>/preferred` (Accept: application/json):
 * `{"normal-version": [...], "deprecated-version": [...], "unpreferred-version"?: [...]}`, newest first.
 * Deprecated and unpreferred versions are flagged `deprecated`. Entries that are not versions are skipped; the result
 * is sorted ascending by `compare`, ties by spelling, so it is deterministic.
 */
export function parsePreferredVersions(json: string, compare: (a: string, b: string) => number): PackageVersion[] {
  let doc: unknown;
  try {
    doc = JSON.parse(json);
  } catch {
    return [];
  }
  if (typeof doc !== 'object' || doc === null) return [];
  const rec = doc as Record<string, unknown>;
  const list = (k: string) => (Array.isArray(rec[k]) ? (rec[k] as unknown[]).filter((v): v is string => typeof v === 'string' && VERSION_RE.test(v)) : []);
  const out = new Map<string, PackageVersion>();
  for (const v of list('normal-version')) out.set(v, { version: v });
  for (const v of [...list('deprecated-version'), ...list('unpreferred-version')]) out.set(v, { version: v, deprecated: true });
  return [...out.values()].sort((a, b) => compare(a.version, b.version) || (a.version < b.version ? -1 : a.version > b.version ? 1 : 0));
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The part of a changelog that is newer than `from`: everything above the first heading-like line naming `from`
 * ("v3.3.9 June 2024", "## 3.3.9", "[3.3.9] - ...", "3.3.9"). Without such a line the whole text is kept. Capped at
 * RELEASE_NOTES_MAX_CHARS.
 */
export function changelogSince(text: string, from: string): string {
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  const head = new RegExp(`^\\s*(?:#+\\s*)?\\[?(?:v|version\\s+|\\S+-)?${escapeRe(from)}(?![0-9]|\\.[0-9])`, 'i');
  const cut = lines.findIndex((l, i) => i > 0 && head.test(l));
  const kept = (cut > 0 ? lines.slice(0, cut) : lines).join('\n').trimEnd();
  return kept.length > RELEASE_NOTES_MAX_CHARS ? kept.slice(0, RELEASE_NOTES_MAX_CHARS) : kept;
}

export class HackageAdapter implements EcosystemAdapter {
  readonly key = 'hackage' as const;
  private readonly base: string;
  constructor(private readonly opts: HackageAdapterOptions) {
    this.base = (opts.baseUrl ?? HACKAGE_URL).replace(/\/+$/, '');
  }

  /**
   * `*.cabal` (declared ranges, `direct`; `lockfile` = cabal.project.freeze or stack.yaml.lock fills `resolved`),
   * `cabal.project.freeze` / `cabal.project.<x>.freeze` / Stackage `cabal.config` (exact pins), or `stack.yaml.lock`
   * (Hackage extra-deps). See manifest.ts.
   */
  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    const base = manifestPath.slice(manifestPath.lastIndexOf('/') + 1);
    const opts: CabalManifestOptions = this.opts.localPackages ? { localPackages: this.opts.localPackages } : {};
    switch (hackageManifestKind(base)) {
      case 'cabal': return parseCabalFile(manifestPath, content, lockfile, opts);
      case 'freeze': return parseCabalFreeze(manifestPath, content);
      case 'stack-lock': return parseStackLock(manifestPath, content);
      default: throw new Error(`hackage: unsupported manifest ${base} (expected *.cabal, cabal.project.freeze or stack.yaml.lock)`);
    }
  }

  /**
   * Reconcile's hook with access to the repository's other files. A `*.cabal` is read in its project context
   * (`resolveCabalProject`): `resolved` comes from cabal.project.freeze, or from stack.yaml's versioned extra-deps over
   * stack.yaml.lock, so a stack project with no committed lock (jgm/pandoc) still inventories its pinned
   * dependencies. Dependencies on the project's other local packages (a `<name>.cabal` in a `packages:` directory)
   * are first-party; git packages (`source-repository-package`, stack `git:` extra-deps) are `nonRegistry` and never
   * resolved. Other files, or no project file at all: as parseManifest.
   */
  parseManifestWithFiles(manifestPath: string, content: string, files?: HaskellProjectFiles): ManifestDeclaration[] {
    const base = manifestPath.slice(manifestPath.lastIndexOf('/') + 1);
    if (!files || hackageManifestKind(base) !== 'cabal') return this.parseManifest(manifestPath, content);
    const ctx = resolveCabalProject(manifestPath, files);
    if (!ctx) return this.parseManifest(manifestPath, content);
    const local = new Set(this.opts.localPackages ?? []);
    const deps = new Set(readCabalFile(manifestPath, content).sections.flatMap((s) => s.dependencies.map((d) => d.name)));
    for (const name of deps) {
      if (ctx.localDirs.some((d) => files.read(d ? `${d}/${name}.cabal` : `${name}.cabal`) !== undefined)) local.add(name);
    }
    return parseCabalFile(manifestPath, content, undefined, {
      localPackages: [...local].sort(), locked: ctx.locked, gitPackages: ctx.gitPackages,
    });
  }

  private packageUrl(name: string): string {
    if (!isHackagePackageName(name)) throw new Error(`hackage: invalid package name ${JSON.stringify(name)}`);
    return `${this.base}/package/${name}`;
  }

  /** Every version from `/package/<name>/preferred`, deprecated ones flagged. Unknown package: []. */
  async listVersions(name: string): Promise<PackageVersion[]> {
    const url = `${this.packageUrl(name)}/preferred`;
    const res = await this.opts.http.request({
      method: 'GET', url, headers: { accept: 'application/json', 'user-agent': HACKAGE_USER_AGENT }, timeoutMs: this.opts.timeoutMs ?? 30_000,
    });
    if (res.status === 404 || res.status === 410) {
      this.opts.logger?.debug('hackage: package not found', { package: name });
      return [];
    }
    if (res.status !== 200) throw new RegistryResponseError('hackage', res.status, url);
    const scheme = this.opts.scheme;
    const cmp = (a: string, b: string) => (scheme.isValid(a) && scheme.isValid(b) ? scheme.compare(a, b) : 0);
    return parsePreferredVersions(bodyText(res.body), cmp);
  }

  /**
   * The changelog of `<name>-<to>` (`/package/<name>-<to>/changelog`, Accept: text/plain), cut at the entry for
   * `from`. "" when the release has no changelog or the server answers with HTML.
   */
  async releaseNotes(name: string, from: string, to: string): Promise<string> {
    if (!VERSION_RE.test(to) || !VERSION_RE.test(from)) return '';
    const url = `${this.packageUrl(name)}-${to}/changelog`;
    const res = await this.opts.http.request({
      method: 'GET', url, headers: { accept: 'text/plain', 'user-agent': HACKAGE_USER_AGENT }, timeoutMs: this.opts.timeoutMs ?? 30_000,
    });
    if (res.status === 404 || res.status === 410) return '';
    if (res.status !== 200) throw new RegistryResponseError('hackage', res.status, url);
    const contentType = Object.entries(res.headers ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? '';
    const text = bodyText(res.body);
    if (/html/i.test(String(contentType)) || /^\s*<(!doctype|html)/i.test(text)) return '';
    return changelogSince(text, from);
  }

  /**
   * Shared selection (selectMinimalSafeUpgrade): the lowest version above current that the advisory does not affect,
   * preferring one inside the Cabal range and free of `otherAdvisories`. Deprecated Hackage versions are skipped like
   * yanked ones. Package names compare exactly (Hackage is case-sensitive: `Cabal` is not `cabal`). The bump is PVP
   * (A.B major). Returns null when no fixed version is published (e.g. HSEC-2023-0007 on `base`, whose remedy is a
   * GHC upgrade).
   */
  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const versions = (await this.listVersions(input.packageName)).map((v) => (v.deprecated ? { ...v, yanked: true } : v));
    return selectMinimalSafeUpgrade({ ecosystem: 'hackage', scheme: this.opts.scheme }, versions, input);
  }
}
