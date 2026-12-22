/**
 * Third-party code pinned OUTSIDE the repository (prebuilt dependency bundles, Flatpak modules) as named
 * coverage gaps. Pure: no I/O, sorted output, byte-identical for identical input.
 *
 * Golden obs-studio: 214 of the 216 shipped (library, version, CVE) keys live in a prebuilt bundle that
 * `CMakePresets.json` pins by date and SHA-256 (`obs-deps` 2026-10-23), and the Linux build pulls BuildStream
 * tarballs, CEF and a Flatpak runtime through `build-aux/com.obsproject.Studio.json`. Nothing in the tree says which
 * libraries those bundles ship, so the scan cannot inventory them; it must at least say so, per pin, instead of
 * reporting "0 findings" (dogfood D8 obs-studio, open bug 1). Resolving a bundle into assets (reading its build
 * scripts at the pinned tag) needs a fetch and is left to a resolver layer.
 */

/** A dependency pinned by version and download location, whose contents are not in the repository. */
export interface ExternalPin {
  /** Where the pin was read (repo-relative). */
  manifestPath: string;
  kind: 'cmake-preset' | 'flatpak-module' | 'flatpak-runtime';
  name: string;
  version?: string;
  /** Download URL / base URL / git URL, when the manifest gives one. */
  url?: string;
  /** git tag or commit (Flatpak git sources). */
  ref?: string;
  label?: string;
}

export interface PinReadResult {
  pins: ExternalPin[];
  /** Manifest content the reader could not use (YAML Flatpak manifests, included module files). */
  unread: string[];
}

export const CMAKE_PRESETS_FILES: ReadonlySet<string> = new Set(['CMakePresets.json']);

const basename = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const dirname = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '');
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === 'string' && v.trim() ? v.trim() : typeof v === 'number' ? String(v) : undefined);

/** Flatpak manifests are named after the reverse-DNS app id (com.obsproject.Studio.json / .yaml / .yml). */
const FLATPAK_NAME = /^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+){2,}\.(json|ya?ml)$/;

/** True when the file may hold external pins (read by FsVendoredLibrarySource). */
export function isPinCandidate(path: string): boolean {
  const b = basename(path);
  return CMAKE_PRESETS_FILES.has(b) || FLATPAK_NAME.test(b);
}

/** JSON with Flatpak's tolerated comments (json-glib accepts slash-star and slash-slash comments outside strings). */
function parseLooseJson(content: string): unknown {
  try { return JSON.parse(content); } catch { /* try without comments */ }
  let out = '';
  for (let i = 0; i < content.length; i++) {
    const c = content[i]!;
    if (c === '"') {
      const start = i;
      for (i++; i < content.length && content[i] !== '"'; i++) if (content[i] === '\\') i++;
      out += content.slice(start, i + 1);
    } else if (c === '/' && content[i + 1] === '*') {
      const end = content.indexOf('*/', i + 2);
      i = end < 0 ? content.length : end + 1;
    } else if (c === '/' && content[i + 1] === '/') {
      const end = content.indexOf('\n', i);
      i = end < 0 ? content.length : end - 1;
    } else out += c;
  }
  try { return JSON.parse(out); } catch { return undefined; }
}

/**
 * CMakePresets.json `vendor` blocks: every object with a `version` and a `baseUrl`/`url` (obs-studio:
 * vendor["obsproject.com/obs-studio"].dependencies.{prebuilt,qt6,cef}). The vendor block is free-form by the CMake
 * spec, so the shape is recognised, not the vendor key. Deduplicated over presets.
 */
export function readCmakePresetPins(manifestPath: string, content: string): ExternalPin[] {
  const doc = parseLooseJson(content);
  if (!isObj(doc)) return [];
  const pins = new Map<string, ExternalPin>();
  const visit = (v: unknown, key: string, depth: number) => {
    if (!isObj(v) || depth > 6) return;
    const version = str(v['version']);
    const url = str(v['baseUrl']) ?? str(v['url']);
    if (version && url) {
      const label = str(v['label']);
      const pin: ExternalPin = { manifestPath, kind: 'cmake-preset', name: key, version, url, ...(label ? { label } : {}) };
      pins.set(`${key}\0${version}\0${url}`, pin);
      return;
    }
    for (const [k, child] of Object.entries(v)) visit(child, k, depth + 1);
  };
  for (const listKey of ['configurePresets', 'buildPresets', 'testPresets', 'packagePresets', 'workflowPresets']) {
    const list = doc[listKey];
    if (!Array.isArray(list)) continue;
    for (const preset of list) if (isObj(preset) && isObj(preset['vendor'])) visit(preset['vendor'], 'vendor', 0);
  }
  if (isObj(doc['vendor'])) visit(doc['vendor'], 'vendor', 0);
  return [...pins.values()].sort(pinCmp);
}

/** Source types that are part of the repository or generated in place: not an external pin. */
const LOCAL_SOURCE_TYPES = new Set(['dir', 'patch', 'script', 'shell', 'inline', 'extra-data']);

/**
 * A Flatpak manifest (JSON): one pin per module with a remote source (file/archive url, git url + tag/commit), and the
 * runtime. Modules whose sources are all local (`dir`, `patch`, ...) are the app itself. A string module entry is an
 * included manifest file, reported as unread. Returns null when the JSON is not a Flatpak manifest. YAML manifests
 * cannot be parsed here (no YAML dependency in this package): they are reported as unread, never silently skipped.
 */
export function readFlatpakPins(manifestPath: string, content: string): PinReadResult | null {
  if (/\.ya?ml$/i.test(manifestPath)) {
    const looksFlatpak = /^(app-id|id)\s*:/m.test(content) && /^modules\s*:/m.test(content) && /^runtime\s*:/m.test(content);
    return looksFlatpak ? { pins: [], unread: [`Flatpak manifest ${manifestPath} (YAML) was not read; its modules and runtime are not inventoried`] } : null;
  }
  const doc = parseLooseJson(content);
  if (!isObj(doc) || !(str(doc['app-id']) ?? str(doc['id'])) || !Array.isArray(doc['modules']) || !str(doc['runtime'])) return null;
  const pins: ExternalPin[] = [];
  const unread: string[] = [];
  const runtime = str(doc['runtime'])!;
  const runtimeVersion = str(doc['runtime-version']);
  pins.push({ manifestPath, kind: 'flatpak-runtime', name: runtime, ...(runtimeVersion ? { version: runtimeVersion } : {}) });
  const walk = (modules: unknown[], depth: number) => {
    for (const m of modules) {
      if (typeof m === 'string') {
        unread.push(`Flatpak module file ${dirname(manifestPath)}${m} (included by ${manifestPath}) was not read; its modules are not inventoried`);
        continue;
      }
      if (!isObj(m) || depth > 8) continue;
      const name = str(m['name']) ?? '(unnamed)';
      const sources = Array.isArray(m['sources']) ? m['sources'].filter(isObj) : [];
      for (const s of sources) {
        const type = str(s['type']) ?? '';
        if (LOCAL_SOURCE_TYPES.has(type)) continue;
        const url = str(s['url']) ?? (Array.isArray(s['mirror-urls']) ? str(s['mirror-urls'][0]) : undefined);
        if (!url) continue;
        const ref = str(s['tag']) ?? str(s['commit']) ?? str(s['branch']);
        pins.push({ manifestPath, kind: 'flatpak-module', name, url, ...(ref ? { ref } : {}) });
      }
      if (Array.isArray(m['modules'])) walk(m['modules'], depth + 1);
    }
  };
  walk(doc['modules'] as unknown[], 0);
  const seen = new Set<string>();
  const unique = pins.filter((p) => { const k = `${p.kind}\0${p.name}\0${p.url ?? ''}\0${p.ref ?? ''}\0${p.version ?? ''}`; return seen.has(k) ? false : (seen.add(k), true); });
  return { pins: unique.sort(pinCmp), unread: [...new Set(unread)].sort(cmp) };
}

function pinCmp(a: ExternalPin, b: ExternalPin): number {
  return cmp(a.manifestPath, b.manifestPath) || cmp(a.kind, b.kind) || cmp(a.name, b.name) || cmp(a.version ?? '', b.version ?? '') || cmp(a.url ?? '', b.url ?? '') || cmp(a.ref ?? '', b.ref ?? '');
}

/** Reads every pin candidate (path -> content); non-pin files are ignored. */
export function readExternalPins(files: readonly { path: string; content: string }[]): PinReadResult {
  const pins: ExternalPin[] = [];
  const unread: string[] = [];
  for (const f of files) {
    if (!isPinCandidate(f.path)) continue;
    if (CMAKE_PRESETS_FILES.has(basename(f.path))) { pins.push(...readCmakePresetPins(f.path, f.content)); continue; }
    const r = readFlatpakPins(f.path, f.content);
    if (r) { pins.push(...r.pins); unread.push(...r.unread); }
  }
  return { pins: pins.sort(pinCmp), unread: [...new Set(unread)].sort(cmp) };
}

/** One coverage gap per pin (Sbom.coverageGaps wording, "vendored:" prefix like the other detector gaps). Sorted. */
export function externalPinGaps(r: PinReadResult): string[] {
  const lines = r.pins.map((p) => {
    switch (p.kind) {
      case 'cmake-preset':
        return `vendored: prebuilt bundle ${p.name} ${p.version} pinned in ${p.manifestPath} (${p.label ? `${p.label}, ` : ''}${p.url}) not inventoried: the libraries it ships are defined outside this repository`;
      case 'flatpak-runtime':
        return `vendored: Flatpak runtime ${p.name}${p.version ? ` ${p.version}` : ''} (${p.manifestPath}) not inventoried: the libraries it provides are not checked`;
      default:
        return `vendored: Flatpak module ${p.name} (${p.manifestPath}: ${p.url}${p.ref ? ` @ ${p.ref}` : ''}) not inventoried`;
    }
  });
  return [...new Set([...lines, ...r.unread.map((u) => `vendored: ${u}`)])].sort(cmp);
}
