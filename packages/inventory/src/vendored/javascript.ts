/**
 * Vendored JavaScript library copies (jQuery, Bootstrap, lodash, moment, ...) committed into a repository
 * (`static/js/jquery-3.6.0.min.js`, `public/vendor/...`). No manifest names them, so before this they were invisible:
 * 8 of 34 golden repositories carry such copies (WebGoat 13, healthchecks 6).
 *
 * Identification, strongest evidence first (never by file name alone when the content says otherwise):
 *   1. banner comment in the first 4 KiB (`/*! jQuery v3.6.0 | ...`), or a library-specific version assignment in the
 *      body (`VERSION="4.17.21"` for lodash, `.version="2.29.4"` for moment, whose minified build has no banner);
 *   2. sha256 of the whole file against `KNOWN_JS_HASHES` (exact npm dist builds, computed from the registry tarballs);
 *   3. a version in the file name (`jquery-1.10.2.min.js`).
 * Only files whose name matches a library's file pattern are read, so look-alikes are excluded by name first
 * (`jquery.flot.js`, `jquery.form.js`, `bootstrap-slider.js`, `bootstrap-native.min.js` are not jQuery/Bootstrap) and by
 * content second (a Laravel `resources/js/bootstrap.js` has no Bootstrap banner, so it is not Bootstrap).
 *
 * Assets: ecosystem npm, the npm package name, `manifestPath` = the file, so the npm advisories match them. A file that
 * looks like a library copy (name matches, larger than 16 KiB or minified) but whose version could not be identified
 * is a named coverage gap, so the census still lists what it cannot read.
 */
import { createHash } from 'node:crypto';
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { assetId, type Asset, type Sbom } from '@cvecatcher/contracts';

export interface JsLibraryRule {
  /** npm package name (the advisory identity). */
  npm: string;
  /** Human name for gaps. */
  label: string;
  /** File base names that may be a copy of this library (lower-cased test). */
  fileName: RegExp;
  /** Banner patterns, searched in the first 4 KiB; group 1 is the version. */
  banner: readonly RegExp[];
  /** Version assignments specific to this library, searched in the whole file; group 1 is the version. */
  body?: readonly RegExp[];
}

const V = '(\\d+\\.\\d+\\.\\d+)';
const re = (s: string, flags = '') => new RegExp(s, flags);

/** The libraries we identify. Order matters only for overlapping file names (first match wins per file). */
export const JS_LIBRARY_RULES: readonly JsLibraryRule[] = [
  {
    npm: 'jquery-ui', label: 'jQuery UI', fileName: /^jquery-ui(?:[-.]\d[\w.]*)?(?:\.custom)?(?:\.min)?\.js$/,
    banner: [re(`jQuery UI - v${V}`)],
  },
  {
    npm: 'jquery', label: 'jQuery', fileName: /^jquery(?:-\d[\d.]*)?(?:\.slim)?(?:\.min)?\.js$/,
    banner: [re(`jQuery (?:JavaScript Library )?v${V}`)],
  },
  {
    npm: 'bootstrap', label: 'Bootstrap', fileName: /^bootstrap(?:-\d[\d.]*)?(?:\.bundle)?(?:\.min)?\.js$/,
    banner: [re(`Bootstrap v${V}`)],
  },
  {
    npm: 'lodash', label: 'lodash', fileName: /^lodash(?:\.core|\.custom)?(?:-\d[\d.]*)?(?:\.min)?\.js$/,
    // Not "Underscore.js 1.8.3" from the lodash 4 banner: only lodash's own version.
    banner: [re(`lodash ${V} \\(Custom Build\\)`, 'i'), re(`\\blodash v${V}`, 'i')],
    body: [re(`\\bVERSION\\s*=\\s*["']${V}["']`), re(`var\\s+\\w+\\s*=\\s*["']${V}["'][^;]{0,80}lodash`, 'i')],
  },
  {
    npm: 'underscore', label: 'Underscore.js', fileName: /^underscore(?:-\d[\d.]*)?(?:[.-]min)?\.js$/,
    banner: [re(`Underscore\\.js ${V}`)],
    body: [re(`\\.VERSION\\s*=\\s*["']${V}["']`), re(`\\bVERSION\\s*=\\s*["']${V}["']`)],
  },
  {
    npm: 'backbone', label: 'Backbone.js', fileName: /^backbone(?:-\d[\d.]*)?(?:[.-]min)?\.js$/,
    banner: [re(`Backbone\\.js ${V}`)],
    body: [re(`\\.VERSION\\s*=\\s*["']${V}["']`), re(`\\bVERSION\\s*[:=]\\s*["']${V}["']`)],
  },
  {
    npm: 'moment-timezone', label: 'Moment Timezone', fileName: /^moment-timezone(?:-with-data[\w-]*)?(?:\.min)?\.js$/,
    banner: [re(`moment-timezone\\.js[\\s\\S]{0,40}?version : ${V}`)],
    body: [re(`\\.version\\s*=\\s*["']${V}["'][^;]{0,40}?\\.dataVersion`), re(`(?:^|[,;{(])\\s*\\w+\\s*=\\s*["']${V}["']\\s*,\\s*\\w+\\s*=\\s*["']20\\d\\d[a-z]["']`)],
  },
  {
    npm: 'moment', label: 'Moment.js', fileName: /^moment(?:-\d[\d.]*)?(?:\.min)?\.js$/,
    banner: [re(`moment\\.js[\\s\\S]{0,40}?version : ${V}`)],
    body: [re(`\\.version\\s*=\\s*["']${V}["']`)],
  },
  { npm: 'handlebars', label: 'Handlebars', fileName: /^handlebars(?:\.runtime)?(?:-v?\d[\d.]*)?(?:\.min)?\.js$/, banner: [re(`handlebars v${V}`, 'i')] },
  { npm: 'angular', label: 'AngularJS', fileName: /^angular(?:-\d[\d.]*)?(?:\.min)?\.js$/, banner: [re(`AngularJS v${V}`)] },
  { npm: 'vue', label: 'Vue.js', fileName: /^vue(?:\.global|\.runtime|\.common)?(?:\.prod)?(?:\.min)?\.js$/, banner: [re(`Vue\\.js v${V}`)] },
  { npm: 'd3', label: 'D3', fileName: /^d3(?:\.v\d+)?(?:\.min)?\.js$/, banner: [re(`d3js\\.org v${V}`), re(`d3 = \\{\\s*version: "${V}"`)] },
  { npm: 'select2', label: 'Select2', fileName: /^select2(?:\.full)?(?:\.min)?\.js$/, banner: [re(`Select2 ${V}`)] },
  { npm: 'datatables.net', label: 'DataTables', fileName: /^(?:jquery\.)?datatables(?:\.min)?\.js$/, banner: [re(`DataTables ${V}`)] },
  { npm: 'knockout', label: 'Knockout', fileName: /^knockout(?:-\d[\d.]*)?(?:\.min|\.debug)?\.js$/, banner: [re(`Knockout JavaScript library v${V}`)] },
  { npm: 'chart.js', label: 'Chart.js', fileName: /^chart(?:\.bundle)?(?:\.umd)?(?:\.min)?\.js$/, banner: [re(`Chart\\.js v${V}`)] },
  { npm: 'dompurify', label: 'DOMPurify', fileName: /^purify(?:\.es|\.cjs)?(?:\.min)?\.js$/, banner: [re(`DOMPurify ${V}`), re(`DOMPurify[^\\n]*/blob/${V}/LICENSE`)] },
];

/**
 * sha256 of exact npm dist builds -> package and version. Computed 2026-11-30 from registry.npmjs.org tarballs
 * (`<package>-<version>.tgz`, the dist files named in the comment). Used when the content has no banner (moment.min.js)
 * and to confirm a copy is unmodified.
 */
export const KNOWN_JS_HASHES: Readonly<Record<string, { npm: string; version: string }>> = {
  // jquery dist/jquery.min.js, dist/jquery.js
  '668b046d12db350ccba6728890476b3efee53b2f42dbb84743e5e9f1ae0cc404': { npm: 'jquery', version: '1.12.4' },
  '430f36f9b5f21aae8cc9dca6a81c4d3d84da5175eaedcf2fdc2c226302cb3575': { npm: 'jquery', version: '1.12.4' },
  '05b85d96f41fff14d8f608dad03ab71e2c1017c2da0914d7c59291bad7a54f8e': { npm: 'jquery', version: '2.2.4' },
  '893e90f6230962e42231635df650f20544ad22affc3ee396df768eaa6bc5a6a2': { npm: 'jquery', version: '2.2.4' },
  '0925e8ad7bd971391a8b1e98be8e87a6971919eb5b60c196485941c3c1df089a': { npm: 'jquery', version: '3.4.1' },
  '5a93a88493aa32aab228bf4571c01207d3b42b0002409a454d404b4d8395bd55': { npm: 'jquery', version: '3.4.1' },
  'f7f6a5894f1d19ddad6fa392b2ece2c5e578cbf7da4ea805b6885eb6985b6e3d': { npm: 'jquery', version: '3.5.1' },
  '416a3b2c3bf16d64f6b5b6d0f7b079df2267614dd6847fc2f3271b4409233c37': { npm: 'jquery', version: '3.5.1' },
  'ff1523fb7389539c84c65aba19260648793bb4f5e29329d2ee8804bc37a3fe6e': { npm: 'jquery', version: '3.6.0' },
  '1fe2bb5390a75e5d61e72c107cab528fc3c29a837d69aab7d200e1dbb5dcd239': { npm: 'jquery', version: '3.6.0' },
  'fc9a93dd241f6b045cbff0481cf4e1901becd0e12fb45166a8f17f95823f0b1a': { npm: 'jquery', version: '3.7.1' },
  '78a85aca2f0b110c29e0d2b137e09f0a1fb7a8e554b499f740d6744dc8962cfe': { npm: 'jquery', version: '3.7.1' },
  // bootstrap dist/js/bootstrap.min.js, dist/js/bootstrap.js (3.x), dist/js/bootstrap.bundle.min.js (4.x, 5.x)
  '53964478a7c634e8dad34ecc303dd8048d00dce4993906de1bacf67f663486ef': { npm: 'bootstrap', version: '3.3.7' },
  '0abe8deb334de1ba743b04d0399e99eba336afed9da72fc4c0a302c99f9238c8': { npm: 'bootstrap', version: '3.3.7' },
  '9ee2fcff6709e4d0d24b09ca0fc56aade12b4961ed9c43fd13b03248bfb57afe': { npm: 'bootstrap', version: '3.4.1' },
  'dbd2a35e72edc7d6bde483481a912f1c38aa57fab2747d9b071d317339ee03a2': { npm: 'bootstrap', version: '3.4.1' },
  '423217abf8775cea2dc30fa1fe3e1c5e24dc359a80f1c37ad29a86094bfe81d1': { npm: 'bootstrap', version: '4.6.2' },
  '19126b874a32753d42c12dfa6c17892bfd93820a5a5100ba1b34da4d07599b49': { npm: 'bootstrap', version: '4.6.2' },
  'de040986d9a3ed89d5d5f9ad6d5727015e9e238c2cd13af8f1b55909386d0864': { npm: 'bootstrap', version: '5.3.3' },
  '0833b2e9c3a26c258476c46266e6877fc75218625162e0460be9a3a098a61c6c': { npm: 'bootstrap', version: '5.3.3' },
  // lodash lodash.min.js, lodash.js
  '55e35a1415438685f71fe809dfb0e94ff9d3b994dd8d8ae8f7206bb878d59a84': { npm: 'lodash', version: '4.17.15' },
  '933bfeafa74baa6cfb898b91d8e7705209785f9455b2810d0738a0745e5cc6d5': { npm: 'lodash', version: '4.17.15' },
  'a9705dfc47c0763380d851ab1801be6f76019f6b67e40e9b873f8b4a0603f7a9': { npm: 'lodash', version: '4.17.21' },
  '4c04561befdf653aef017a42ac5addf68ea943cdfca6bdee5ce04e04e8139f54': { npm: 'lodash', version: '4.17.21' },
  // moment min/moment.min.js, moment.js
  '73de4254959530e4d1d9bec586379184f96b4953dacf9cd5e5e2bdd7bfeceef7': { npm: 'moment', version: '2.29.1' },
  'f0075677245792b113c801a56bd36682461596ac3830e1d1eac2499ad1460184': { npm: 'moment', version: '2.29.1' },
  'f343aa319a17a3fc372ee6ad5af482b9bf6a298cb22652b4aa7502604821071f': { npm: 'moment', version: '2.29.4' },
  'c33f09a4e1230f3075be8d2a94081108d52f62d3c30b9a238941fe80790267c6': { npm: 'moment', version: '2.29.4' },
  // underscore underscore-min.js, underscore.js
  'a1b6400a21ddee090e93d8882ffa629963132785bfa41b0abbea199d278121e9': { npm: 'underscore', version: '1.8.3' },
  '4b328e42c558197d5b99d7727cfcc60bac9763fad660651230e8baf93f6067ed': { npm: 'underscore', version: '1.8.3' },
  '25f436e933246f279adc4967725a4d915e0fc7a6419d3b956a945bb5782dc6e5': { npm: 'underscore', version: '1.13.6' },
  '56bf845439057fbf61e9925905b3c5bea88886604189dcb5312bd5281e4415f5': { npm: 'underscore', version: '1.13.6' },
};

export type JsEvidence = 'banner' | 'body' | 'hash' | 'file-name';

export interface VendoredJsLibrary {
  path: string;
  npm: string;
  version: string;
  evidence: JsEvidence;
  /** The file is byte-identical to the npm dist build of that version. */
  unmodified: boolean;
}

export interface VendoredJsResult {
  libraries: VendoredJsLibrary[];
  /** Library-looking files whose version could not be identified (path + library label). */
  unidentified: { path: string; label: string }[];
}

const base = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const FILE_NAME_VERSION = /[-.]v?(\d+\.\d+\.\d+)(?=[.-])/;

/** The rule a file name belongs to, if any (pure). */
export function jsRuleForPath(path: string): JsLibraryRule | undefined {
  const name = base(path).toLowerCase();
  if (!name.endsWith('.js')) return undefined;
  return JS_LIBRARY_RULES.find((r) => r.fileName.test(name));
}

/** Identifies one candidate file (pure). `content` is the whole file. */
export function identifyJsLibrary(path: string, content: string): { library?: VendoredJsLibrary; unidentified?: { path: string; label: string } } | undefined {
  const rule = jsRuleForPath(path);
  if (!rule) return undefined;
  const hash = createHash('sha256').update(content).digest('hex');
  const known = KNOWN_JS_HASHES[hash];
  const head = content.slice(0, 4096);
  for (const b of rule.banner) {
    const v = b.exec(head)?.[1];
    if (v) return { library: { path, npm: rule.npm, version: v, evidence: 'banner', unmodified: known?.npm === rule.npm && known.version === v } };
  }
  if (known && known.npm === rule.npm) return { library: { path, npm: rule.npm, version: known.version, evidence: 'hash', unmodified: true } };
  for (const b of rule.body ?? []) {
    const v = b.exec(content)?.[1];
    if (v) return { library: { path, npm: rule.npm, version: v, evidence: 'body', unmodified: false } };
  }
  // A banner of ANOTHER library (jquery.min.js that is really Zepto, a Laravel bootstrap.js) is not this library.
  const looksLikeCopy = content.length > 16 * 1024 || /\.min\.js$/i.test(path);
  const nameVersion = FILE_NAME_VERSION.exec(base(path))?.[1];
  if (nameVersion && looksLikeCopy) return { library: { path, npm: rule.npm, version: nameVersion, evidence: 'file-name', unmodified: false } };
  return looksLikeCopy ? { unidentified: { path, label: rule.label } } : undefined;
}

/** Directories never searched: installed packages and build output are not committed copies. */
const SKIP = new Set(['node_modules', '.git', 'bower_components', '.venv', 'venv', '__pycache__', 'target', '.gradle', '.idea', '.turbo', 'coverage']);

/** Finds and identifies vendored library copies in a checkout. Deterministic (sorted by path). */
export async function scanVendoredJavaScript(root: string, o: { excluded?: (rel: string) => boolean; maxBytes?: number } = {}): Promise<VendoredJsResult> {
  const max = o.maxBytes ?? 4 * 1024 * 1024;
  const out: VendoredJsResult = { libraries: [], unidentified: [] };
  const visit = async (dir: string): Promise<void> => {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => cmp(a.name, b.name))) {
      const full = join(dir, e.name);
      const rel = relative(root, full).split(sep).join('/');
      if (o.excluded?.(rel)) continue;
      if (e.isDirectory()) { if (!SKIP.has(e.name)) await visit(full); continue; }
      if (!e.isFile() || !jsRuleForPath(rel)) continue;
      let content: string;
      try {
        if ((await stat(full)).size > max) continue;
        content = await readFile(full, 'utf8');
      } catch { continue; }
      const r = identifyJsLibrary(rel, content);
      if (r?.library) out.libraries.push(r.library);
      if (r?.unidentified) out.unidentified.push(r.unidentified);
    }
  };
  await visit(root);
  return out;
}

/** npm assets for the identified copies (sorted by id) and one gap line per unidentified copy. */
export function vendoredJsAssets(r: VendoredJsResult, sbom: Pick<Sbom, 'tenantId' | 'targetId'>): { assets: Asset[]; gaps: string[] } {
  const assets = r.libraries.map((l): Asset => {
    const purl = `pkg:npm/${encodeURIComponent(l.npm)}@${encodeURIComponent(l.version)}`;
    return {
      id: assetId(sbom.tenantId, sbom.targetId, l.path, purl), tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: 'npm',
      name: l.npm, version: l.version, location: { targetId: sbom.targetId, manifestPath: l.path, direct: true },
    };
  }).sort((a, b) => cmp(a.id, b.id));
  const gaps = r.unidentified.map((u) => `vendored: ${u.path} looks like a copy of ${u.label}, but its version could not be identified (no banner, unknown build)`).sort(cmp);
  return { assets, gaps };
}

/** Adds vendored JavaScript copies to the SBOM (assets + gaps). */
export async function applyVendoredJavaScript(sbom: Sbom, o: { root: string; excluded?: (rel: string) => boolean }): Promise<{ sbom: Sbom; result: VendoredJsResult }> {
  const result = await scanVendoredJavaScript(o.root, o.excluded ? { excluded: o.excluded } : {});
  const { assets, gaps } = vendoredJsAssets(result, sbom);
  if (!assets.length && !gaps.length) return { sbom, result };
  const ids = new Set(sbom.components.map((c) => c.id));
  const components = [...sbom.components, ...assets.filter((a) => !ids.has(a.id))].sort((a, b) => cmp(a.id, b.id));
  const coverageGaps = [...new Set([...(sbom.coverageGaps ?? []), ...gaps])].sort(cmp);
  return { sbom: { ...sbom, components, ...(coverageGaps.length ? { coverageGaps } : {}) }, result };
}

/** True for a manifestPath that is a vendored copy (a .js file), not a manifest. Census ecosystem coverage ignores these. */
export function isVendoredJsPath(manifestPath: string): boolean {
  return /\.m?js$/i.test(manifestPath);
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
