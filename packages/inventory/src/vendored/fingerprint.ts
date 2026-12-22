/**
 * Identify copied third-party C/C++ source trees by file fingerprints, when no version header says what they
 * are (or to check what the header says).
 *
 * Fingerprint = git blob id (sha1 of "blob <size>\0" + bytes), truncated to 16 hex digits. Two reasons:
 *  1. The index is built from upstream git TREES only (`tools/fingerprint-index`, blobless clones): no source is
 *     downloaded to build it, and every release of every library costs one `git ls-tree`.
 *  2. On the scan side the blob ids of a git checkout come from `git ls-tree -r` without reading a single file. Only a
 *     non-git upload has to be read, in memory, to compute them (and is dropped right after).
 * Normalisation: a file whose raw blob id is unknown is retried with CRLF -> LF and a leading BOM removed (the
 * difference a Windows checkout or an editor introduces). Whitespace or comment rewrites are a patch, not a copy, and
 * show up as a lower consistency.
 *
 * Index format (`FingerprintIndex`): per library, its releases (version, tag, tag commit, number of indexed files) and
 * a map hash -> release list ("0-4,7"). A hash shared by two libraries (freetype's bundled zlib subset) is dropped by
 * the builder: it says nothing about which library a directory is.
 *
 * Pure: no I/O. Output sorted, byte-identical for identical input.
 */
import { createHash } from 'node:crypto';
import type { CpeId } from './rules.js';

export const FINGERPRINT_FORMAT = 'cvecatcher-fingerprints/1';
export const FINGERPRINT_HASH_HEX = 16;

export interface FingerprintRelease {
  version: string;
  tag: string;
  /** Commit the tag points to (peeled). */
  commit?: string;
  /** Number of indexed files in this release (after size/path filtering). */
  files: number;
}

export interface FingerprintLibrary {
  /** Library id; equal to a `VENDORED_RULES` id when one exists, so header and fingerprint detections merge. */
  id: string;
  /** NVD CPE identities (first = primary). */
  cpes: CpeId[];
  /** Upstream repository URL (OSV GIT ranges). */
  repo: string;
  /** Releases, oldest first. Release indices in `hashes` refer to this array. */
  releases: FingerprintRelease[];
  /** 16-hex fingerprint -> release index list, ranges allowed: "0-4,7,9-12". */
  hashes: Record<string, string>;
}

/** The "fingerprint index" contract: what tools/fingerprint-index writes and the scanner reads. */
export interface FingerprintIndex {
  format: typeof FINGERPRINT_FORMAT;
  /** How fingerprints are computed. */
  hash: 'git-blob-sha1/16';
  /** ISO timestamp of the build (not used for matching). */
  generatedAt: string;
  libraries: FingerprintLibrary[];
}

/** Loads the index (from the image, a data directory, or the test index). */
export interface FingerprintIndexSource {
  load(): Promise<FingerprintIndex>;
}

// ------------------------------------------------------------------ hashing
/** Full git blob id (40 hex) of the bytes. */
export function gitBlobId(bytes: Uint8Array): string {
  return createHash('sha1').update(`blob ${bytes.byteLength}\0`).update(bytes).digest('hex');
}

/** Index key of a git blob id. */
export function fingerprintKey(blobId: string): string {
  return blobId.slice(0, FINGERPRINT_HASH_HEX).toLowerCase();
}

/** CRLF -> LF and a leading UTF-8 BOM removed; null when that changes nothing (no second lookup needed). */
export function normalizeSource(bytes: Uint8Array): Uint8Array | null {
  let start = 0;
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) start = 3;
  let cr = false;
  for (let i = start; i < bytes.length - 1; i++) if (bytes[i] === 13 && bytes[i + 1] === 10) { cr = true; break; }
  if (!cr && start === 0) return null;
  const out = new Uint8Array(bytes.length - start);
  let n = 0;
  for (let i = start; i < bytes.length; i++) {
    if (bytes[i] === 13 && bytes[i + 1] === 10) continue;
    out[n++] = bytes[i]!;
  }
  return out.subarray(0, n);
}

/** Fingerprints of one file's bytes: raw first, then the normalised form when it differs. */
export function fileFingerprints(bytes: Uint8Array): string[] {
  const raw = fingerprintKey(gitBlobId(bytes));
  const norm = normalizeSource(bytes);
  return norm ? [raw, fingerprintKey(gitBlobId(norm))] : [raw];
}

// ------------------------------------------------------------------ range lists
export function encodeReleaseList(indices: readonly number[]): string {
  const s = [...new Set(indices)].sort((a, b) => a - b);
  const parts: string[] = [];
  for (let i = 0; i < s.length;) {
    let j = i;
    while (j + 1 < s.length && s[j + 1] === s[j]! + 1) j++;
    parts.push(j > i ? `${s[i]}-${s[j]}` : `${s[i]}`);
    i = j + 1;
  }
  return parts.join(',');
}

export function decodeReleaseList(list: string): number[] {
  const out: number[] = [];
  for (const part of list.split(',')) {
    if (!part) continue;
    const m = /^(\d+)(?:-(\d+))?$/.exec(part);
    if (!m) throw new Error('fingerprint index: bad release list');
    const a = Number(m[1]);
    const b = m[2] === undefined ? a : Number(m[2]);
    for (let i = a; i <= b; i++) out.push(i);
  }
  return out;
}

// ------------------------------------------------------------------ compiled index
interface Posting { lib: number; releases: string }

/** Lookup structure over an index; build once per process. */
export class CompiledFingerprintIndex {
  readonly libraries: readonly FingerprintLibrary[];
  private readonly postings = new Map<string, Posting[]>();
  private readonly decoded = new Map<string, number[]>();

  constructor(index: FingerprintIndex) {
    if (index.format !== FINGERPRINT_FORMAT || index.hash !== 'git-blob-sha1/16') throw new Error('fingerprint index: unsupported format');
    this.libraries = [...index.libraries].sort((a, b) => cmp(a.id, b.id));
    this.libraries.forEach((lib, i) => {
      for (const [h, releases] of Object.entries(lib.hashes)) {
        const list = this.postings.get(h);
        if (list) list.push({ lib: i, releases }); else this.postings.set(h, [{ lib: i, releases }]);
      }
    });
  }

  get size(): number { return this.postings.size; }

  /** (library index, release indices) for a fingerprint. */
  lookup(key: string): { lib: number; releases: number[] }[] {
    const ps = this.postings.get(key);
    if (!ps) return [];
    return ps.map((p) => {
      let d = this.decoded.get(p.releases);
      if (!d) { d = decodeReleaseList(p.releases); this.decoded.set(p.releases, d); }
      return { lib: p.lib, releases: d };
    });
  }
}

// ------------------------------------------------------------------ matching
export interface HashedFile {
  /** Repo-relative "/" path. */
  path: string;
  /** Fingerprint keys of the file (raw first, normalised second). */
  keys: readonly string[];
}

export interface FingerprintMatch {
  library: string;
  cpes: CpeId[];
  repo: string;
  /** Directory the copy lives in ("" = repo root, otherwise ends with "/"). */
  root: string;
  /** Best release; null when several releases explain the files equally well. */
  version: string | null;
  tag?: string;
  commit?: string;
  /** Releases tied for best (versions), oldest first; one entry when unique. */
  candidates: string[];
  /** Files under root whose fingerprint belongs to this library (any release). */
  matchedFiles: number;
  /** Of those, files identical to the best release. */
  consistentFiles: number;
  /** Indexed files of the best release. */
  releaseFiles: number;
  /** consistentFiles / matchedFiles, scaled down when fewer than `strongFiles` files agree. 0..1, 2 decimals. */
  confidence: number;
  /** Up to 5 matched paths (evidence; paths only). */
  sample: string[];
}

export interface MatchOptions {
  /** Fewer agreeing files than this: not reported at all (noise). Default 3. */
  minFiles?: number;
  /** Files needed for full confidence. Default 8. */
  strongFiles?: number;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const dirOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '');

/** Container directory names (same list the vendored detector uses for unidentified directories). */
const CONTAINERS = new Set(['deps', 'third_party', 'third-party', 'thirdparty', '3rdparty', '3rd_party', 'vendor', 'vendored', 'external', 'externals', 'extern', 'subprojects']);

/**
 * Group key for a matched file: the deepest `<container>/<name>/` above it, otherwise its first path segment.
 * Within a group the copy's root is the longest common directory of its matched files.
 */
function groupKey(path: string): string {
  const segs = path.split('/');
  for (let i = segs.length - 3; i >= 0; i--) if (CONTAINERS.has(segs[i]!.toLowerCase())) return `${segs.slice(0, i + 2).join('/')}/`;
  return segs.length > 1 ? `${segs[0]}/` : '';
}

function commonDir(paths: readonly string[]): string {
  let prefix = dirOf(paths[0]!);
  for (const p of paths) while (prefix && !p.startsWith(prefix)) prefix = dirOf(prefix.slice(0, -1));
  return prefix;
}

/**
 * Best-matching release per (library, directory). A release "explains" a file when the file's fingerprint is in that
 * release. The best release explains the most files; ties are broken by the share of the release's own files that
 * are present (a vendored copy is usually most of one release), and remaining ties stay ambiguous (version null).
 */
export function matchFingerprints(files: readonly HashedFile[], index: CompiledFingerprintIndex, opts: MatchOptions = {}): FingerprintMatch[] {
  const minFiles = opts.minFiles ?? 3;
  const strong = opts.strongFiles ?? 8;
  // (lib, group) -> files with their release sets
  const groups = new Map<string, { lib: number; files: { path: string; releases: number[] }[] }>();
  for (const f of [...files].sort((a, b) => cmp(a.path, b.path))) {
    const seen = new Set<number>();
    for (const key of f.keys) {
      for (const hit of index.lookup(key)) {
        if (seen.has(hit.lib)) continue;
        seen.add(hit.lib);
        const g = `${hit.lib}\u0000${groupKey(f.path)}`;
        const entry = groups.get(g) ?? { lib: hit.lib, files: [] };
        entry.files.push({ path: f.path, releases: hit.releases });
        groups.set(g, entry);
      }
    }
  }
  const out: FingerprintMatch[] = [];
  for (const { lib, files: matched } of groups.values()) {
    const library = index.libraries[lib]!;
    const hits = new Map<number, number>();
    for (const f of matched) for (const r of f.releases) hits.set(r, (hits.get(r) ?? 0) + 1);
    let best = 0;
    for (const n of hits.values()) best = Math.max(best, n);
    // small libraries (cJSON: 5 indexed files, 2 usually copied) need fewer agreeing files; never fewer than 2
    const smallest = Math.min(...[...hits.keys()].map((r) => library.releases[r]!.files));
    const need = (n: number) => Math.min(n, Math.max(2, Math.ceil(smallest * 0.4)));
    if (best < need(minFiles)) continue;
    const coverage = (r: number) => (hits.get(r) ?? 0) / Math.max(1, library.releases[r]!.files);
    const top = [...hits.entries()].filter(([, n]) => n === best).map(([r]) => r);
    const bestCov = Math.max(...top.map(coverage));
    const tied = top.filter((r) => Math.abs(coverage(r) - bestCov) < 1e-9).sort((a, b) => a - b);
    const unique = tied.length === 1 ? library.releases[tied[0]!]! : null;
    const chosen = library.releases[tied[0]!]!;
    const confidence = Math.round((best / matched.length) * Math.min(1, best / need(strong)) * 100) / 100;
    out.push({
      library: library.id,
      cpes: library.cpes.map((c) => ({ ...c })),
      repo: library.repo,
      root: commonDir(matched.map((f) => f.path)),
      version: unique ? unique.version : null,
      ...(unique ? { tag: unique.tag } : {}),
      ...(unique?.commit ? { commit: unique.commit } : {}),
      candidates: tied.map((r) => library.releases[r]!.version),
      matchedFiles: matched.length,
      consistentFiles: best,
      releaseFiles: chosen.files,
      confidence,
      sample: matched.slice(0, 5).map((f) => f.path),
    });
  }
  return out.sort((a, b) => cmp(a.root, b.root) || cmp(a.library, b.library));
}

// ------------------------------------------------------------------ building (tools/fingerprint-index, tests)
export interface IndexBuildFile {
  path: string;
  /** Full or truncated git blob id. */
  blobId: string;
  size: number;
}

export interface IndexBuildLibrary {
  id: string;
  cpes: CpeId[];
  repo: string;
  /** Any order; sorted by `order` (or as given) before indexing. */
  releases: { version: string; tag: string; commit?: string; files: readonly IndexBuildFile[] }[];
}

export interface IndexBuildOptions {
  /** Files smaller than this are not indexed (license stubs, one-line headers collide across projects). Default 256. */
  minSize?: number;
  /** Path filter on the upstream path (tests, fuzzers, docs and examples are rarely vendored). */
  include?: (path: string) => boolean;
  generatedAt?: string;
}

/** Fingerprint of the empty file: never evidence of anything. */
export const EMPTY_BLOB_KEY = 'e69de29bb2d1d643';

// tests/docs/examples are rarely vendored; third-party/, deps/, vendor/ ... are OTHER libraries the upstream bundles
// (nghttp2 ships http-parser and llhttp): indexing them would name a vendored llhttp "nghttp2".
const UPSTREAM_SKIP = /(^|\/)(tests?|testing|testdata|fuzz|fuzzing|oss-fuzz|docs?|examples?|demos?|samples?|benchmarks?|win32\/vs|projects|build|ci|\.github|third[-_]?party|3rd[-_]?party|thirdparty|vendor|vendored|deps|external|externals|extern|subprojects|bundled)\//i;

/** True for upstream files worth indexing: C/C++ sources outside test/docs/example trees. */
export function defaultIndexInclude(path: string): boolean {
  return /\.(c|cc|cpp|cxx|h|hh|hpp|hxx|inc|inl|ipp|s|asm)$/i.test(path) && !UPSTREAM_SKIP.test(path);
}

/**
 * Builds the index. A fingerprint present in two libraries is dropped from both (it cannot tell them apart). Releases
 * keep the given order (oldest first); output is deterministic for identical input (except `generatedAt`).
 */
export function buildFingerprintIndex(libs: readonly IndexBuildLibrary[], opts: IndexBuildOptions = {}): FingerprintIndex {
  const minSize = opts.minSize ?? 256;
  const include = opts.include ?? defaultIndexInclude;
  const perLib = libs.map((lib) => {
    const map = new Map<string, number[]>();
    const releases: FingerprintRelease[] = lib.releases.map((r, i) => {
      let n = 0;
      const seen = new Set<string>();
      for (const f of r.files) {
        if (f.size < minSize || !include(f.path)) continue;
        const k = fingerprintKey(f.blobId);
        if (k === EMPTY_BLOB_KEY) continue;
        if (seen.has(k)) continue;
        seen.add(k);
        n++;
        const list = map.get(k);
        if (list) list.push(i); else map.set(k, [i]);
      }
      return { version: r.version, tag: r.tag, ...(r.commit ? { commit: r.commit } : {}), files: n };
    });
    return { lib, map, releases };
  });
  const owners = new Map<string, number>();
  for (const { map } of perLib) for (const k of map.keys()) owners.set(k, (owners.get(k) ?? 0) + 1);
  const libraries: FingerprintLibrary[] = perLib.map(({ lib, map, releases }) => {
    const hashes: Record<string, string> = {};
    for (const k of [...map.keys()].sort()) if (owners.get(k) === 1) hashes[k] = encodeReleaseList(map.get(k)!);
    return { id: lib.id, cpes: lib.cpes.map((c) => ({ ...c })), repo: lib.repo, releases, hashes };
  });
  return { format: FINGERPRINT_FORMAT, hash: 'git-blob-sha1/16', generatedAt: opts.generatedAt ?? '1970-01-01T00:00:00Z', libraries: libraries.sort((a, b) => cmp(a.id, b.id)) };
}

/** Releases summarised for a gap line: "1.2.12, 1.2.13" or "1.2.3 .. 1.2.13 (9 releases)". */
export function describeCandidates(c: readonly string[]): string {
  return c.length <= 4 ? c.join(', ') : `${c[0]} .. ${c[c.length - 1]} (${c.length} releases)`;
}
