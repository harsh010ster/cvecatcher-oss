/**
 * Meson wraps (subprojects/*.wrap: [wrap-file] archives, [wrap-git] url + revision) and Flatpak modules (JSON
 * manifests: archive/file URLs with a version in the name, git sources with tag or commit). Flatpak parsing reuses
 * the WP-60 pin reader; a pin that names a version or commit becomes a component, the rest stay the WP-60 gaps.
 */
import { readFlatpakPins } from '../vendored/pins.js';
import { purlSegment } from '../vendored/components.js';
import { downloadRef, gitRef, nameVersionFromArchive, plainVersion, ruleForName, type BuildInstall, type BuildScriptReader, type UpstreamRef } from './common.js';

export function isMesonWrap(path: string): boolean {
  return /(^|\/)subprojects\/[^/]+\.wrap$/.test(path);
}

export function parseIni(content: string): Map<string, Map<string, string>> {
  const out = new Map<string, Map<string, string>>();
  let cur: Map<string, string> | null = null;
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const s = /^\[([^\]]+)\]$/.exec(line);
    if (s) { cur = new Map(); out.set(s[1]!.trim(), cur); continue; }
    const kv = /^([^=]+?)\s*=\s*(.*)$/.exec(line);
    if (kv && cur) cur.set(kv[1]!.trim(), kv[2]!.trim());
  }
  return out;
}

function toInstall(file: string, line: number, how: string, r: UpstreamRef, extra: Partial<BuildInstall> = {}): BuildInstall {
  const matchable = plainVersion(r.version);
  return {
    file, line, how, ecosystem: 'generic', name: r.name, version: r.version, certainty: r.certainty, matchable,
    ...(matchable ? {} : { versionStatus: 'unresolved' as const }), purl: r.purl,
    ...(r.cpe ? { cpe: r.cpe } : {}), ...(r.repo ? { repo: r.repo } : {}), ...(r.commit ? { commit: r.commit } : {}), ...extra,
  };
}

export function readMesonWrap(file: string, content: string): { installs: BuildInstall[]; gaps: string[] } {
  const ini = parseIni(content);
  const stem = file.slice(file.lastIndexOf('/') + 1).replace(/\.wrap$/, '');
  const wf = ini.get('wrap-file');
  if (wf) {
    // wrapdb_version "1.3.1-2" (upstream-revision), else the archive name, else directory "zlib-1.3.1"
    const wrapdb = /^(\d[\w.]*?)-\d+$/.exec(wf.get('wrapdb_version') ?? '')?.[1];
    const fromFile = nameVersionFromArchive(wf.get('source_filename') ?? '');
    const fromDir = /^(.+?)-(\d+(?:\.\d+)+)$/.exec(wf.get('directory') ?? '');
    const version = wrapdb ?? fromFile?.version ?? fromDir?.[2];
    if (!version) return { installs: [], gaps: [`build-script: ${file} (Meson wrap ${stem}) names no version; not inventoried`] };
    const url = wf.get('source_url');
    const fromUrl = url ? downloadRef(url) : null;
    const rule = ruleForName(stem) ?? ruleForName(fromFile?.name ?? '');
    const name = rule?.id ?? fromUrl?.name ?? stem;
    const r: UpstreamRef = fromUrl && fromUrl.version === version ? fromUrl
      : { name, version, certainty: 'resolved', purl: `pkg:generic/${purlSegment(name)}@${purlSegment(version)}`, ...(rule?.cpes[0] ? { cpe: rule.cpes[0] } : {}) };
    return { installs: [toInstall(file, 1, 'meson:wrap-file', { ...r, name: rule?.id ?? r.name })], gaps: [] };
  }
  const wg = ini.get('wrap-git');
  if (wg?.get('url')) {
    const rev = wg.get('revision');
    const r = gitRef(wg.get('url')!, rev, stem);
    if (!r.version && !r.commit) return { installs: [], gaps: [`build-script: ${file} (Meson wrap ${stem}) follows ${rev ?? 'HEAD'} of ${wg.get('url')}; the commit is decided at build time`] };
    return { installs: [toInstall(file, 1, 'meson:wrap-git', r)], gaps: [] };
  }
  return { installs: [], gaps: [] };
}

export const MESON_WRAP_READER: BuildScriptReader = { accepts: isMesonWrap, read: readMesonWrap };

const FLATPAK_NAME = /^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+){2,}\.json$/;

export function readFlatpakModules(file: string, content: string): { installs: BuildInstall[]; gaps: string[] } {
  const r = readFlatpakPins(file, content);
  if (!r) return { installs: [], gaps: [] };
  const installs: BuildInstall[] = [];
  for (const p of r.pins) {
    if (p.kind !== 'flatpak-module' || !p.url) continue;
    const isGit = /\.git$|^git:|^git@/.test(p.url) || (p.ref !== undefined && !/\.(tar|zip|tgz|xz|bz2)/.test(p.url));
    const ref = isGit ? gitRef(p.url, p.ref, p.name) : downloadRef(p.url);
    if (!ref || (!ref.version && !ref.commit)) continue;
    installs.push(toInstall(file, 1, 'flatpak:module', ref));
  }
  return { installs, gaps: [] };
}

export const FLATPAK_READER: BuildScriptReader = { accepts: (p) => FLATPAK_NAME.test(p.slice(p.lastIndexOf('/') + 1)), read: readFlatpakModules };
