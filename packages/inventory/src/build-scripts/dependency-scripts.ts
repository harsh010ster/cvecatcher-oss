/**
 * Dependency build scripts that declare one dependency each in a fixed header (obs-deps, many "build-deps" repos):
 *
 *   zsh/sh:  local name='FFmpeg'  local version='8.1.2'  local url='https://github.com/FFmpeg/FFmpeg.git'  local hash='38b8…'
 *   pwsh:    [string] $Name = 'zlib'  [string] $Version = '1.3.1'  [string] $Uri = '…zlib.git'  [string] $Hash = "51b7…"
 *
 * A script counts only when name, version (starting with a digit) and an http(s)/git URL are all assigned near the
 * top, so ordinary shell scripts are not read as dependencies. The declared version wins over the tag; a 40-hex hash is
 * the upstream commit (OSV GIT ranges). Pure.
 */
import { purlSegment } from '../vendored/components.js';
import { COMMIT, downloadRef, gitRef, identityForName, plainVersion, type BuildInstall, type BuildScriptReader } from './common.js';

export function isDependencyScript(path: string): boolean {
  return /\.(zsh|sh|bash|ps1|psm1)$/i.test(path);
}

const SH = /^\s*(?:local|typeset|declare|export|readonly)?\s*(?:-[A-Za-z]+\s+)*(name|version|url|uri|hash|commit)\s*=\s*(['"]?)([^'"\s]+)\2\s*$/i;
const PS = /^\s*(?:\[[A-Za-z]+\]\s*)?\$(Name|Version|Url|Uri|Hash|Commit)\s*=\s*(['"])([^'"]+)\2\s*,?\s*$/i;

export function readDependencyScript(file: string, content: string): { installs: BuildInstall[]; gaps: string[] } {
  const vals = new Map<string, { value: string; line: number }>();
  const lines = content.split(/\r?\n/).slice(0, 80);
  lines.forEach((l, i) => {
    const m = SH.exec(l) ?? PS.exec(l);
    if (!m) return;
    const key = m[1]!.toLowerCase().replace('uri', 'url').replace('commit', 'hash');
    if (!vals.has(key)) vals.set(key, { value: m[3]!, line: i + 1 });
  });
  const name = vals.get('name')?.value, version = vals.get('version')?.value, url = vals.get('url')?.value;
  if (!name || !version || !url || !/^\d/.test(version) || !/^(https?|git|ssh):\/\/|^git@/.test(url) || /\$/.test(name + version + url)) return { installs: [], gaps: [] };
  const hash = vals.get('hash')?.value;
  const commit = hash && COMMIT.test(hash) ? hash.toLowerCase() : undefined;
  const isGit = /\.git$/.test(url) || /^git[@:]/.test(url) || commit !== undefined;
  const ref = isGit ? gitRef(url, commit, name) : downloadRef(url);
  const known = identityForName(name);
  const id = ref?.cpe ? ref.name : known?.id ?? name.toLowerCase();
  const cpe = ref?.cpe ?? known?.cpe;
  const gh = /github\.com[/:]([^/]+)\/([^/.]+)/i.exec(url);
  const purl = gh ? `pkg:github/${purlSegment(gh[1]!.toLowerCase())}/${purlSegment(gh[2]!.toLowerCase())}@${purlSegment(version)}` : `pkg:generic/${purlSegment(id)}@${purlSegment(version)}`;
  const matchable = plainVersion(version);
  return {
    installs: [{
      file, line: vals.get('version')!.line, how: 'script:dependency', ecosystem: 'generic', name: id, version, certainty: 'resolved', matchable,
      ...(matchable ? {} : { versionStatus: 'unresolved' as const }), purl,
      ...(cpe ? { cpe } : {}), ...(isGit || ref?.repo ? { repo: ref?.repo ?? url } : {}), ...(commit ? { commit } : {}),
    }],
    gaps: [],
  };
}

export const DEPENDENCY_SCRIPT_READER: BuildScriptReader = { accepts: isDependencyScript, read: readDependencyScript };
