import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { bodyText, RegistryResponseError, selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';

export const GO_PROXY = 'https://proxy.golang.org';

export interface GoAdapterOptions {
  http: HttpClient;
  /**
   * Compares versions WITHOUT the leading "v" (OSV Go ranges are written "1.2.3"). The adapter strips it
   * before every scheme call and restores the caller's spelling in results.
   */
  scheme: VersionScheme;
  logger?: Logger;
  /** GOPROXY base URL (proxy.golang.org by default). */
  proxyUrl?: string;
  timeoutMs?: number;
  /** Max concurrent /@v/<v>.info requests in listVersions. */
  infoConcurrency?: number;
}

/** Go module proxy case-encoding: every upper-case letter becomes "!" + lower-case. */
export function escapeModulePath(p: string): string {
  return p.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`);
}

export const stripV = (v: string) => (v.startsWith('v') ? v.slice(1) : v);
export const isGoPrerelease = (v: string) => /^v?\d+\.\d+\.\d+-/.test(v);

const unquote = (s: string) => (/^".*"$|^`.*`$/.test(s) ? s.slice(1, -1) : s);

export interface GoModLine { verb: string; args: string[]; comment: string }

/** Tokenise go.mod into directive lines, expanding "verb ( ... )" blocks. */
export function goModLines(content: string): GoModLine[] {
  const out: GoModLine[] = [];
  let block: string | null = null;
  for (const raw of content.split(/\r?\n/)) {
    const ci = raw.indexOf('//');
    const code = (ci >= 0 ? raw.slice(0, ci) : raw).trim();
    const comment = ci >= 0 ? raw.slice(ci + 2).trim() : '';
    if (block !== null) {
      if (code === ')') { block = null; continue; }
      if (code) out.push({ verb: block, args: code.split(/\s+/), comment });
      continue;
    }
    if (!code) continue;
    const parts = code.split(/\s+/);
    const verb = parts[0]!;
    if (parts[1] === '(' && parts.length === 2) { block = verb; continue; }
    out.push({ verb, args: parts.slice(1), comment });
  }
  return out;
}

/** Package name OSV uses for the Go standard library (GO-* stdlib advisories). */
export const GO_STDLIB = 'stdlib';

/** The placeholder version Go tooling writes for a module that only exists through a local replace. */
export const GO_ZERO_PSEUDO_VERSION = 'v0.0.0-00010101000000-000000000000';

/** "./x", "../x", "/abs" or a Windows path: a replace target on disk, not a module version. */
export const isLocalReplaceTarget = (to: string) => /^(\.{1,2}([/\\]|$)|\/|[A-Za-z]:[/\\])/.test(to);

/**
 * go.mod. go.mod is the source of truth for a module's build list (Go >= 1.17 lists every module, with
 * "// indirect" for the transitive ones), so we never need `go list` or the toolchain:
 *   - require lines and blocks; "// indirect" (also "// indirect; why") gives direct: false.
 *   - replace m [v] => m v'      : same module, `resolved` is v' (what is compiled).
 *   - replace m [v] => other v'  : a module replace; the declaration is reported under the REPLACEMENT module path and
 *     version (the code that is compiled, which is what advisories are about); `constraint` keeps the required version.
 *   - replace m [v] => ../path   : a local directory. Never matched as a version: `resolved` is omitted (inventory lists
 *     the module as unresolved). The same holds for the zero pseudo-version placeholder without any replace.
 *   - stdlib: from the `toolchain` directive (goX.Y.Z, exact, resolved "vX.Y.Z"), else from the `go` directive, which is
 *     only a minimum language version: constraint ">=vX.Y.Z" without `resolved` (inventory lists it as a range, it is not
 *     matched; dogfood containerd: `go 1.27.0` but released with 1.27.4, all 15 stdlib advisories fixed there).
 */
export function parseGoMod(manifestPath: string, content: string): ManifestDeclaration[] {
  const lines = goModLines(content);
  const decls = new Map<string, ManifestDeclaration>();
  for (const l of lines) {
    if (l.verb !== 'require' || l.args.length < 2) continue;
    const name = unquote(l.args[0]!), version = unquote(l.args[1]!);
    const indirect = /(^|;\s*)indirect(\s*;|$)/.test(l.comment);
    const d: ManifestDeclaration = { name, constraint: version, direct: !indirect, manifestPath };
    if (version !== GO_ZERO_PSEUDO_VERSION) d.resolved = version;
    decls.set(name, d);
  }
  const renamed = new Map<string, ManifestDeclaration>();
  for (const l of lines) {
    if (l.verb !== 'replace') continue;
    const arrow = l.args.indexOf('=>');
    if (arrow < 1 || arrow > 2) continue;
    const from = unquote(l.args[0]!), fromVersion = arrow === 2 ? unquote(l.args[1]!) : undefined;
    const to = l.args[arrow + 1] ? unquote(l.args[arrow + 1]!) : undefined, toVersion = l.args[arrow + 2] ? unquote(l.args[arrow + 2]!) : undefined;
    const d = decls.get(from);
    if (!d || !to || (fromVersion !== undefined && fromVersion !== d.constraint)) continue;
    if (isLocalReplaceTarget(to) || !toVersion) {
      delete d.resolved;
    } else if (to === from) {
      d.resolved = toVersion;
    } else {
      decls.delete(from);
      renamed.set(to, { ...d, name: to, resolved: toVersion });
    }
  }
  // A replacement target that is also required keeps the require line's entry (it is the same module).
  for (const [name, d] of renamed) if (!decls.has(name)) decls.set(name, d);

  const toolchain = lines.find((l) => l.verb === 'toolchain')?.args[0];
  const goDirective = lines.find((l) => l.verb === 'go')?.args[0];
  const tc = toolchain ? /^go(\d+\.\d+(?:\.\d+)?)$/.exec(toolchain)?.[1] : undefined;
  const gv = goDirective && /^\d+\.\d+(?:\.\d+)?$/.test(goDirective) ? goDirective : undefined;
  if (tc) decls.set(GO_STDLIB, { name: GO_STDLIB, constraint: `go${tc}`, resolved: `v${goFull(tc)}`, direct: false, manifestPath });
  else if (gv) decls.set(GO_STDLIB, { name: GO_STDLIB, constraint: `>=v${goFull(gv)}`, direct: false, manifestPath });
  const out = [...decls.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return isToolOnlyModule(lines) ? out.map((d) => ({ ...d, scope: 'development' as const })) : out;
}

/**
 * A go.mod that exists only to pin `go tool` binaries (Go 1.24 `tool` directives) and imports nothing itself.
 * Go writes every requirement of such a module as `// indirect`, the tool's own module included (golden grafana:
 * `.citools/src/{air,cue,golangci-lint,govulncheck,lefthook,swagger}/go.mod`, 1,000+ modules). Its whole build list
 * is developer tooling: it never ships. A module with `tool` lines AND a direct requirement is a normal program
 * whose graph mixes tool and product dependencies; go.mod alone cannot separate them, so it keeps the default scope.
 */
export function isToolOnlyModule(lines: readonly GoModLine[]): boolean {
  if (!lines.some((l) => l.verb === 'tool' && l.args.length > 0)) return false;
  return !lines.some((l) => l.verb === 'require' && l.args.length >= 2 && !/(^|;\s*)indirect(\s*;|$)/.test(l.comment));
}

/** "1.22" -> "1.22.0" (Go release versions before 1.21 had no ".0"; OSV writes stdlib ranges as X.Y.Z). */
const goFull = (v: string) => (v.split('.').length === 2 ? `${v}.0` : v);

/** retract directives from a go.mod: single versions and [lo, hi] intervals (inclusive). */
export function parseRetractions(goMod: string): { lo: string; hi: string }[] {
  const out: { lo: string; hi: string }[] = [];
  for (const l of goModLines(goMod)) {
    if (l.verb !== 'retract') continue;
    const joined = l.args.join(' ');
    const iv = /^\[\s*([^,\s]+)\s*,\s*([^\]\s]+)\s*\]$/.exec(joined);
    if (iv) out.push({ lo: iv[1]!, hi: iv[2]! });
    else if (l.args[0]) out.push({ lo: l.args[0], hi: l.args[0] });
  }
  return out;
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]!); }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  return out;
}

export class GoAdapter implements EcosystemAdapter {
  readonly key = 'go' as const;
  private readonly proxy: string;
  constructor(private readonly opts: GoAdapterOptions) {
    this.proxy = (opts.proxyUrl ?? GO_PROXY).replace(/\/+$/, '');
  }

  parseManifest(manifestPath: string, content: string, _lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    // go.sum carries hashes, not selections; go.mod (Go >= 1.17) already lists the full build list.
    const base = manifestPath.slice(manifestPath.lastIndexOf('/') + 1);
    if (base !== 'go.mod') throw new Error(`go: unsupported manifest ${base} (expected go.mod)`);
    return parseGoMod(manifestPath, content);
  }

  private async get(url: string): Promise<{ status: number; text: string }> {
    const res = await this.opts.http.request({ method: 'GET', url, timeoutMs: this.opts.timeoutMs ?? 30_000 });
    return { status: res.status, text: res.status === 200 ? bodyText(res.body) : '' };
  }

  private cmp = (a: string, b: string) => this.opts.scheme.compare(stripV(a), stripV(b));
  private valid = (v: string) => this.opts.scheme.isValid(stripV(v));

  /** Tagged versions from /@v/list with retracted ones marked yanked. */
  private async taggedVersions(modulePath: string): Promise<PackageVersion[]> {
    const base = `${this.proxy}/${escapeModulePath(modulePath)}/@v`;
    const list = await this.get(`${base}/list`);
    if (list.status === 404 || list.status === 410) {
      this.opts.logger?.debug('go: module not found', { module: modulePath });
      return [];
    }
    if (list.status !== 200) throw new RegistryResponseError('go', list.status, `${base}/list`);
    const versions = [...new Set(list.text.split(/\s+/).filter(Boolean))];
    const ordered = versions.filter(this.valid).sort(this.cmp);
    // Go reads retractions from the go.mod of the latest release (or latest pre-release if there is none).
    const latest = ordered.filter((v) => !isGoPrerelease(v)).at(-1) ?? ordered.at(-1);
    let retracted: { lo: string; hi: string }[] = [];
    if (latest) {
      const mod = await this.get(`${base}/${escapeModulePath(latest)}.mod`);
      if (mod.status === 200) retracted = parseRetractions(mod.text).filter((r) => this.valid(r.lo) && this.valid(r.hi));
      else this.opts.logger?.debug('go: no go.mod for latest version; retractions unknown', { module: modulePath, status: mod.status });
    }
    const isRetracted = (v: string) => this.valid(v) && retracted.some((r) => this.cmp(v, r.lo) >= 0 && this.cmp(v, r.hi) <= 0);
    return versions.map((version) => (isRetracted(version) ? { version, yanked: true } : { version }));
  }

  async listVersions(modulePath: string): Promise<PackageVersion[]> {
    const versions = await this.taggedVersions(modulePath);
    const base = `${this.proxy}/${escapeModulePath(modulePath)}/@v`;
    return mapLimit(versions, this.opts.infoConcurrency ?? 8, async (pv) => {
      const info = await this.get(`${base}/${escapeModulePath(pv.version)}.info`);
      if (info.status !== 200) return pv;
      try {
        const j = JSON.parse(info.text) as { Version?: unknown; Time?: unknown };
        return typeof j.Time === 'string' ? { ...pv, publishedAt: j.Time } : pv;
      } catch {
        return pv;
      }
    });
  }

  /** The Go proxy serves no release notes; returns "" (allowed by the contract). */
  async releaseNotes(_modulePath: string, _from: string, _to: string): Promise<string> {
    return '';
  }

  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    // .info lookups are not needed to choose a version; skip them.
    const versions = await this.taggedVersions(input.packageName);
    const fix = selectMinimalSafeUpgrade({ ecosystem: 'go', scheme: this.opts.scheme, toScheme: stripV, isPrerelease: isGoPrerelease }, versions, input);
    if (!fix || input.currentVersion.startsWith('v')) return fix;
    return { ...fix, targetVersion: stripV(fix.targetVersion), fixedVersions: fix.fixedVersions.map(stripV) };
  }
}
