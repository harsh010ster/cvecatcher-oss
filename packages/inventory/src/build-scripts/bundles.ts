/**
 * Resolve prebuilt dependency bundles pinned OUTSIDE the repository (WP-60 `ExternalPin`, e.g. obs-studio's
 * CMakePresets.json `prebuilt` = obsproject/obs-deps release 2026-10-23) by reading the bundle's own build scripts at
 * the pinned tag, with the same build-script readers.
 *
 * The fetch goes to the bundle's public repository from our worker, never to the customer, and runs nothing from it.
 * It still tells that host which bundle is in use, so it is a separate workspace setting (`resolvePinnedBundles`,
 * default off), like the public hash lookup.
 */
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { assetId, type CommandRunner, type Logger, type TenantId } from '@cvecatcher/contracts';
import { fsCodeTree, type CodeTree } from '../vendored/code-tree.js';
import { sortComponents, type IdentifiedComponent } from '../vendored/components.js';
import type { ExternalPin } from '../vendored/pins.js';
import { gitRef, plainVersion, type BuildInstall, type BuildScriptReader } from './common.js';
import { BuildScriptInstallSource, DEFAULT_BUILD_SCRIPT_READERS, installComponent } from './source.js';

/** Fetches a repository at a ref as a read-only tree; null when it does not exist. */
export interface BundleFetcher {
  fetch(repo: string, ref: string): Promise<CodeTree | null>;
}

/** Where a pin's build scripts live: GitHub release downloads -> the repo at the tag named by the pin's version. */
export function bundleSourceOf(pin: ExternalPin): { repo: string; ref: string } | null {
  if (pin.kind !== 'cmake-preset' || !pin.url || !pin.version) return null;
  const m = /^https:\/\/github\.com\/([^/]+)\/([^/]+)\/releases\/download\/?$/i.exec(pin.url.replace(/\/+$/, '/'));
  return m ? { repo: `https://github.com/${m[1]}/${m[2]}`, ref: pin.version } : null;
}

/** git shallow clone of one tag (blobs over 2 MiB are not fetched: build scripts are small). */
export class GitBundleFetcher implements BundleFetcher {
  private readonly dirs: string[] = [];
  constructor(private readonly runner: CommandRunner, private readonly workDir: string) {}

  async fetch(repo: string, ref: string): Promise<CodeTree | null> {
    if (!/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(repo) || !/^[\w.+-]+$/.test(ref)) return null;
    const dir = await mkdtemp(join(this.workDir, 'bundle-'));
    this.dirs.push(dir);
    const res = await this.runner.run({ bin: 'git', args: ['clone', '--quiet', '--depth', '1', '--branch', ref, '--filter=blob:limit=2m', '--no-tags', '--', repo, dir], env: { GIT_TERMINAL_PROMPT: '0' }, timeoutMs: 120_000 });
    return res.exitCode === 0 ? fsCodeTree(dir) : null;
  }

  async close(): Promise<void> {
    await Promise.all(this.dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
  }
}

export interface BundleResolution {
  components: IdentifiedComponent[];
  coverageGaps: string[];
  /** Pins turned into components (their WP-60 "not inventoried" gaps no longer apply). */
  resolved: ExternalPin[];
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export async function resolvePinnedBundles(
  pins: readonly ExternalPin[],
  fetcher: BundleFetcher,
  ctx: { tenantId: TenantId; targetId: string; readers?: readonly BuildScriptReader[]; logger?: Logger },
): Promise<BundleResolution> {
  const components: IdentifiedComponent[] = [];
  const gaps: string[] = [];
  const resolved: ExternalPin[] = [];
  const source = new BuildScriptInstallSource({ readers: ctx.readers ?? DEFAULT_BUILD_SCRIPT_READERS });
  // several pins can name the same repository and tag (obs-studio: `prebuilt` and `qt6` are both obs-deps@2026-10-23)
  const groups = new Map<string, { src: { repo: string; ref: string }; pins: ExternalPin[] }>();
  for (const pin of pins) {
    const src = bundleSourceOf(pin);
    if (!src) continue;
    const k = `${src.repo}@${src.ref}`;
    const g = groups.get(k) ?? { src, pins: [] };
    g.pins.push(pin);
    groups.set(k, g);
  }
  for (const { src, pins: group } of groups.values()) {
    const pin = group[0]!;
    const names = group.map((p) => p.name).join('+');
    let tree: CodeTree | null = null;
    try { tree = await fetcher.fetch(src.repo, src.ref); } catch (e) {
      ctx.logger?.warn('bundle fetch failed', { repo: src.repo, ref: src.ref, error: e instanceof Error ? e.name : 'unknown' });
    }
    if (!tree) { gaps.push(`build-script: bundle ${names} ${pin.version} (${src.repo} @ ${src.ref}) could not be fetched; not inventoried`); continue; }
    const r = await source.scan({ tree, tenantId: ctx.tenantId, targetId: ctx.targetId, options: { enabled: true } });
    // one component per (purl, commit); a script without a commit is dropped when another one names the commit
    const byPurl = new Map<string, IdentifiedComponent[]>();
    for (const c of r.components) {
      if (c.asset.location.scope === 'development') continue;
      const list = byPurl.get(c.asset.purl ?? c.asset.name) ?? [];
      if (!list.some((x) => x.commit === c.commit)) list.push(c);
      byPurl.set(c.asset.purl ?? c.asset.name, list);
    }
    let n = 0;
    for (const list of byPurl.values()) {
      const withCommit = list.filter((c) => c.commit);
      for (const c of withCommit.length ? withCommit : list.slice(0, 1)) {
        const inner = c.evidence[0]?.path ?? '';
        const asset = {
          ...c.asset,
          id: assetId(ctx.tenantId, ctx.targetId, pin.manifestPath, `${c.asset.purl}#bundle:${src.repo}@${src.ref}#${c.commit ?? ''}`),
          location: { ...c.asset.location, manifestPath: pin.manifestPath, direct: false },
        };
        components.push({ ...c, asset, evidence: [{ path: pin.manifestPath, how: `bundle:${c.evidence[0]?.how ?? 'script'}`, detail: `${names} ${pin.version} = ${src.repo} @ ${src.ref}, ${inner}` }] });
        n++;
      }
    }
    if (!n) {
      // not a bundle of build scripts: the pinned release IS the dependency (Sparkle 2.9.2 from its GitHub releases)
      const ref = gitRef(src.repo, src.ref, pin.name);
      const version = ref.version || src.ref;
      const install: BuildInstall = {
        file: pin.manifestPath, line: 1, how: 'cmake-preset:release', ecosystem: 'generic', name: ref.name, version, certainty: 'resolved',
        matchable: plainVersion(version), ...(plainVersion(version) ? {} : { versionStatus: 'unresolved' as const }), purl: ref.purl,
        ...(ref.cpe ? { cpe: ref.cpe } : {}), repo: src.repo,
      };
      const c = installComponent(install, ctx.tenantId, ctx.targetId);
      components.push({ ...c, evidence: [{ path: pin.manifestPath, how: 'cmake-preset:release', detail: `${names} ${pin.version} = ${src.repo} release ${src.ref} (no build scripts in it)` }] });
    }
    resolved.push(...group);
  }
  return { components: sortComponents(components), coverageGaps: [...new Set(gaps)].sort(cmp), resolved };
}
