/**
 * Pure detection core: given repo-relative paths and the content of the candidate files, identify vendored libraries.
 * No I/O; output is sorted and byte-identical for identical input.
 */
import { canonicalRepoUrl, TEST_ONLY_NAMES, VENDORED_RULES, type CpeId, type VendoredRule } from './rules.js';

export interface DetectedLibrary {
  /** Rule id or, for libraries known only from metadata (README.chromium), the directory name. */
  name: string;
  /** Exact version from the library's own header/metadata; null when only a revision (or nothing) is known. */
  version: string | null;
  /** Upstream commit declared by metadata (README.chromium `Revision:`), lowercased. */
  revision?: string;
  cpes: CpeId[];
  /** Upstream repo URLs (primary first), from the rule or README.chromium `URL:`. */
  repos: string[];
  /** Library root directory ("" = repo root, otherwise ends with "/"). */
  root: string;
  /** Evidence file the version was read from (repo-relative). */
  evidence: string;
  /** Additional evidence (e.g. README.chromium merged into a header detection). */
  extraEvidence: string[];
  how: 'header' | 'readme.chromium';
  testOnly: boolean;
  /** The rule that identified the library (absent for metadata-only libraries). */
  ruleId?: string;
}

export const README_CHROMIUM = 'README.chromium';
export const GITMODULES = '.gitmodules';

/** Path segment-aligned suffix test: "deps/uv/include/uv/version.h" ends with "include/uv/version.h". */
export function hasPathSuffix(path: string, suffix: string): boolean {
  return path === suffix || path.endsWith(`/${suffix}`);
}

function basename(p: string): string {
  const i = p.lastIndexOf('/');
  return i < 0 ? p : p.slice(i + 1);
}
function dirOf(p: string): string {
  const i = p.lastIndexOf('/');
  return i < 0 ? '' : p.slice(0, i + 1);
}

/** Basenames worth reading, from the rule suffixes plus the generic metadata files. */
export function candidateBasenames(rules: readonly VendoredRule[] = VENDORED_RULES): Set<string> {
  const out = new Set<string>([README_CHROMIUM, GITMODULES]);
  for (const r of rules) for (const f of r.files) out.add(basename(f));
  return out;
}

/** True when the file should be read by the detector. */
export function isCandidate(path: string, names: ReadonlySet<string> = candidateBasenames()): boolean {
  return names.has(basename(path));
}

// ------------------------------------------------------------------ README.chromium
export interface ChromiumReadme {
  name?: string;
  shortName?: string;
  url?: string;
  version?: string;
  revision?: string;
  cpePrefix?: string;
}

export function parseChromiumReadme(content: string): ChromiumReadme {
  const out: ChromiumReadme = {};
  const keys: Record<string, keyof ChromiumReadme> = {
    'name': 'name', 'short name': 'shortName', 'url': 'url', 'version': 'version', 'revision': 'revision', 'cpeprefix': 'cpePrefix',
  };
  for (const line of content.split(/\r?\n/)) {
    const m = /^([A-Za-z][A-Za-z ]*):\s*(.*?)\s*$/.exec(line);
    if (!m) continue;
    const k = keys[m[1]!.toLowerCase()];
    if (k && out[k] === undefined && m[2]) out[k] = m[2];
    if (/^description$/i.test(m[1]!)) break;
  }
  return out;
}

/** vendor/product (and version, if any) from a CPE 2.2 URI or 2.3 formatted string; null for "unknown" etc. */
export function cpeIdFromString(cpe: string): { id: CpeId; version?: string } | null {
  const s = cpe.trim().toLowerCase();
  let parts: string[];
  if (s.startsWith('cpe:/')) parts = s.slice(5).split(':');
  else if (s.startsWith('cpe:2.3:')) parts = s.slice(8).split(':');
  else return null;
  const [part, vendor, product, version] = parts;
  if (part !== 'a' || !vendor || !product || vendor === '*' || product === '*' || /[^a-z0-9_.\-~%!]/.test(vendor + product)) return null;
  return { id: { vendor, product }, ...(version && version !== '*' && version !== '-' ? { version } : {}) };
}

const REVISION = /^[0-9a-f]{7,64}$/i;
const NO_VERSION = /^(n\/a|na|none|unknown|git|head|master|main|-)$/i;

function readmeLibrary(path: string, content: string): DetectedLibrary | null {
  const r = parseChromiumReadme(content);
  const cpe = r.cpePrefix ? cpeIdFromString(r.cpePrefix) : null;
  const rawVersion = r.version && !NO_VERSION.test(r.version) ? r.version : cpe?.version;
  const version = rawVersion && /^\d[0-9A-Za-z.+_-]*$/.test(rawVersion) ? rawVersion : null;
  const revision = r.revision && REVISION.test(r.revision) ? r.revision.toLowerCase() : undefined;
  if (!version && !revision && !cpe) return null;
  const root = dirOf(path);
  const dirName = basename(root.slice(0, -1)) || 'root';
  const name = dirName.toLowerCase();
  return {
    name,
    version,
    ...(revision ? { revision } : {}),
    cpes: cpe ? [cpe.id] : [],
    repos: r.url && /^https?:\/\/\S+$/.test(r.url) ? [r.url] : [],
    root,
    evidence: path,
    extraEvidence: [],
    how: 'readme.chromium',
    testOnly: TEST_ONLY_NAMES.has(name),
  };
}

// ------------------------------------------------------------------ detection
export interface DetectInput {
  /** Repo-relative "/"-separated path. */
  path: string;
  content: string;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const sameCpe = (a: CpeId, b: CpeId) => a.vendor === b.vendor && a.product === b.product;

/**
 * Identifies libraries from candidate files. Rules first (one detection per library root and rule id; the first
 * evidence suffix listed in the rule wins), then README.chromium files, which either enrich the header detection in
 * the same directory (revision, URL: the HEADER version wins, e.g. Chromium's zlib README says 1.3.2 while zlib.h says
 * 1.3.2.1-motley) or stand alone. Output sorted by (root, name).
 */
export function detectLibraries(files: readonly DetectInput[], rules: readonly VendoredRule[] = VENDORED_RULES): DetectedLibrary[] {
  const sorted = [...files].sort((a, b) => cmp(a.path, b.path));
  const byKey = new Map<string, { lib: DetectedLibrary; rank: number }>();
  for (const f of sorted) {
    for (const rule of rules) {
      // one detection per (file, rule): the first (most specific) suffix that matches defines the library root
      const rank = rule.files.findIndex((suffix) => hasPathSuffix(f.path, suffix));
      if (rank < 0) continue;
      const suffix = rule.files[rank]!;
      if (rule.pathOk && !rule.pathOk(f.path)) continue;
      let version: string | null;
      try { version = rule.extract(f.content, f.path); } catch { version = null; }
      if (version === null) continue;
      const root = f.path.slice(0, f.path.length - suffix.length);
      const key = `${root}\u0000${rule.id}`;
      const prev = byKey.get(key);
      if (prev && prev.rank <= rank) continue;
      byKey.set(key, {
        rank,
        lib: {
          name: rule.id, version, cpes: rule.cpes.map((c) => ({ ...c })), repos: [...(rule.repos ?? [])], root, evidence: f.path,
          extraEvidence: [], how: 'header', testOnly: rule.testOnly ?? false, ruleId: rule.id,
        },
      });
    }
  }
  const libs = [...byKey.values()].map((v) => v.lib);

  for (const f of sorted) {
    if (basename(f.path) !== README_CHROMIUM) continue;
    const r = readmeLibrary(f.path, f.content);
    if (!r) continue;
    const host = libs.find((l) => l.how === 'header' && l.root === r.root && (r.cpes.length === 0 || l.cpes.some((c) => r.cpes.some((d) => sameCpe(c, d)))));
    if (host) {
      if (r.revision && !host.revision) host.revision = r.revision;
      for (const u of r.repos) if (!host.repos.some((x) => canonicalRepoUrl(x) === canonicalRepoUrl(u))) host.repos.push(u);
      host.extraEvidence.push(r.evidence);
      continue;
    }
    libs.push(r);
  }
  return libs.sort((a, b) => cmp(a.root, b.root) || cmp(a.name, b.name) || cmp(a.evidence, b.evidence));
}

// ------------------------------------------------------------------ .gitmodules
export interface SubmoduleDecl {
  /** Path of the submodule, repo-relative (prefixed with the .gitmodules directory for nested ones). */
  path: string;
  url: string;
  /** Path of the .gitmodules file that declares it. */
  declaredIn: string;
}

export function parseGitmodules(gitmodulesPath: string, content: string): SubmoduleDecl[] {
  const base = dirOf(gitmodulesPath);
  const out: SubmoduleDecl[] = [];
  let cur: { path?: string; url?: string } | null = null;
  const flush = () => {
    if (cur?.path && cur.url) out.push({ path: `${base}${cur.path.replace(/^\.?\/+/, '').replace(/\/+$/, '')}`, url: cur.url, declaredIn: gitmodulesPath });
  };
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith('[')) { flush(); cur = /^\[submodule\s+"[^"]*"\]$/.test(line) ? {} : null; continue; }
    if (!cur) continue;
    const m = /^(path|url)\s*=\s*(.+)$/.exec(line);
    if (m) cur[m[1] as 'path' | 'url'] = m[2]!.trim();
  }
  flush();
  return out.sort((a, b) => cmp(a.path, b.path));
}

/** Parses `git ls-files -s` output and returns gitlink (mode 160000) path -> commit. */
export function parseGitlinks(lsFilesStage: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const line of lsFilesStage.split('\n')) {
    const m = /^160000 ([0-9a-f]{40,64}) \d\t(.+)$/.exec(line);
    if (m) out.set(m[2]!, m[1]!);
  }
  return out;
}
