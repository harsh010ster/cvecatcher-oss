/**
 * CodeFingerprintSource scans a CodeTree for copied C/C++ libraries using a FingerprintIndex, and (only when a
 * workspace setting allows it) asks OSV's determineversion API about directories the local index does not know.
 *
 * Opt-in per workspace (`FingerprintScanOptions.enabled`): it looks at files beyond dependency manifests. On a git
 * checkout it reads no file at all (blob ids come from `git ls-tree`); on an upload it reads C/C++ sources in memory.
 */
import { createHash } from 'node:crypto';
import { assetId, type Asset, type HttpClient, type Logger, type TenantId } from '@cvecatcher/contracts';
import type { CodeTree, CodeTreeEntry } from './code-tree.js';
import type { IdentifiedComponent } from './components.js';
import type { DetectedLibrary } from './detect.js';
import {
  CompiledFingerprintIndex, describeCandidates, fileFingerprints, fingerprintKey, matchFingerprints,
  type FingerprintIndex, type FingerprintMatch, type HashedFile, type MatchOptions,
} from './fingerprint.js';
import { canonicalRepoUrl, rulesByRepo, TEST_ONLY_NAMES, VENDORED_RULES, type CpeId } from './rules.js';

/** C/C++ (and assembly) source extensions that are fingerprinted. */
export const FINGERPRINT_EXTENSIONS = /\.(c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|h\+\+|inc|inl|ipp|s|asm)$/i;

export interface FingerprintScanOptions {
  /** Workspace opt-in. Off: the scan returns nothing and reads nothing. */
  enabled: boolean;
  /**
   * Workspace setting "allow public hash lookup". Off (default): no hash leaves our infrastructure. On: directories
   * the local index cannot identify are sent (file paths relative to the directory + MD5 hashes, never content) to OSV
   * determineversion.
   */
  publicHashLookup?: boolean;
  /** Matches at or above this confidence (and with a unique best release) are matched by version. Default 0.9. */
  matchConfidence?: number;
  /** Files larger than this are not fingerprinted. Default 4 MiB. */
  maxFileBytes?: number;
  /** At most this many files are hashed by reading (non-git trees). Default 50 000. */
  maxReadFiles?: number;
  match?: MatchOptions;
}

export interface FingerprintScanInput {
  tree: CodeTree;
  tenantId: TenantId;
  targetId: string;
  options: FingerprintScanOptions;
  /** Header/README detections of the same checkout (FsVendoredLibrarySource), to confirm instead of duplicating. */
  headerLibraries?: readonly DetectedLibrary[];
  /** Directories with C/C++ code nobody identified (unidentifiedVendorDirs), for the public lookup. */
  unidentifiedDirs?: readonly string[];
}

export interface FingerprintScanStats {
  /** Source files considered (by extension and size). */
  candidates: number;
  /** Files whose fingerprint came from git without reading. */
  fromGit: number;
  /** Files read in memory to hash them. */
  filesRead: number;
  bytesRead: number;
  /** Hashes sent to the public lookup (0 unless enabled). */
  hashesSentPublic: number;
}

export interface FingerprintScanResult {
  components: IdentifiedComponent[];
  matches: FingerprintMatch[];
  coverageGaps: string[];
  stats: FingerprintScanStats;
}

/** OSV determineversion client port (hashes in, candidate releases out). */
export interface DetermineVersionClient {
  determine(query: { name: string; files: { path: string; md5Base64: string }[] }): Promise<DetermineVersionMatch[]>;
}

export interface DetermineVersionMatch {
  score: number;
  repo: string;
  tag?: string;
  version?: string;
  commit?: string;
}

const OSV_DETERMINE_VERSION_URL = 'https://api.osv.dev/v1experimental/determineversion';

/** OSV `/v1experimental/determineversion`: file paths + MD5 hashes only. Uses the injected HttpClient. */
export class OsvDetermineVersionClient implements DetermineVersionClient {
  constructor(private readonly http: HttpClient, private readonly url = OSV_DETERMINE_VERSION_URL) {}

  async determine(query: { name: string; files: { path: string; md5Base64: string }[] }): Promise<DetermineVersionMatch[]> {
    const body = JSON.stringify({ name: query.name, file_hashes: query.files.map((f) => ({ file_path: f.path, hash: f.md5Base64 })) });
    const res = await this.http.request({ method: 'POST', url: this.url, headers: { 'content-type': 'application/json' }, body, timeoutMs: 60_000 });
    if (res.status !== 200) throw new Error(`determineversion: HTTP ${res.status}`);
    return parseDetermineVersion(new TextDecoder().decode(res.body));
  }
}

export function parseDetermineVersion(json: string): DetermineVersionMatch[] {
  let doc: unknown;
  try { doc = JSON.parse(json); } catch { return []; }
  const matches = (doc as { matches?: unknown }).matches;
  if (!Array.isArray(matches)) return [];
  const out: DetermineVersionMatch[] = [];
  for (const m of matches) {
    if (typeof m !== 'object' || m === null) continue;
    const r = (m as { repo_info?: Record<string, unknown> }).repo_info;
    const score = (m as { score?: unknown }).score;
    if (!r || typeof r['address'] !== 'string' || typeof score !== 'number') continue;
    const s = (k: string) => (typeof r[k] === 'string' && r[k] ? (r[k] as string) : undefined);
    const tag = s('tag'), version = s('version'), commit = s('commit');
    out.push({ score, repo: r['address'] as string, ...(tag ? { tag } : {}), ...(version ? { version } : {}), ...(commit ? { commit } : {}) });
  }
  return out.sort((a, b) => b.score - a.score || cmp(a.repo, b.repo));
}

export interface CodeFingerprintSourceDeps {
  index: FingerprintIndex | CompiledFingerprintIndex;
  logger?: Logger;
  /** Required for `publicHashLookup`; never called when the setting is off. */
  determineVersion?: DetermineVersionClient;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const DEV_SEGMENTS = new Set(['test', 'tests', 'testing', 'testdata', 'test-data', 'fixtures', 'examples', 'example', 'samples', 'benchmark', 'benchmarks', 'docs', 'doc']);
const isDev = (root: string) => root.split('/').some((s) => DEV_SEGMENTS.has(s.toLowerCase()));

/** pkg:github/<owner>/<repo>@<v> for GitHub upstreams, else pkg:generic/<id>@<v>. */
export function upstreamPurl(id: string, repo: string | undefined, version: string): string {
  const at = version ? `@${encodeURIComponent(version)}` : '';
  const gh = repo ? /^(?:https?:\/\/)?github\.com\/([^/\s]+)\/([^/\s#?]+?)(?:\.git)?\/?$/i.exec(repo.replace(/^git\+/, '')) : null;
  if (gh) return `pkg:github/${encodeURIComponent(gh[1]!.toLowerCase())}/${encodeURIComponent(gh[2]!.toLowerCase())}${at}`;
  return `pkg:generic/${encodeURIComponent(id)}${at}`;
}

/** CPE 2.3 for a library version (update NA for plain releases, like vendoredCpe). */
export function upstreamCpe(c: CpeId, version: string | null): string {
  const q = (s: string) => s.replace(/[^A-Za-z0-9_.-]/g, (ch) => `\\${ch}`);
  if (!version) return `cpe:2.3:a:${q(c.vendor)}:${q(c.product)}:*:*:*:*:*:*:*:*`;
  const plain = /^\d+(\.\d+)*[a-z]?$/i.test(version);
  return `cpe:2.3:a:${q(c.vendor)}:${q(c.product)}:${q(version)}:${plain ? '-' : '*'}:*:*:*:*:*:*`;
}

export class CodeFingerprintSource {
  private readonly index: CompiledFingerprintIndex;

  constructor(private readonly deps: CodeFingerprintSourceDeps) {
    this.index = deps.index instanceof CompiledFingerprintIndex ? deps.index : new CompiledFingerprintIndex(deps.index);
  }

  async scan(input: FingerprintScanInput): Promise<FingerprintScanResult> {
    const stats: FingerprintScanStats = { candidates: 0, fromGit: 0, filesRead: 0, bytesRead: 0, hashesSentPublic: 0 };
    if (!input.options.enabled) return { components: [], matches: [], coverageGaps: [], stats };
    const o = input.options;
    const maxBytes = o.maxFileBytes ?? 4 * 1024 * 1024;
    const maxRead = o.maxReadFiles ?? 50_000;
    const threshold = o.matchConfidence ?? 0.9;
    const gaps: string[] = [];

    const entries = (await input.tree.list()).filter((e) => !e.gitlink && e.size > 0 && e.size <= maxBytes && FINGERPRINT_EXTENSIONS.test(e.path));
    stats.candidates = entries.length;
    const hashed: HashedFile[] = [];
    let skipped = 0;
    for (const e of entries) {
      if (e.blobId) { hashed.push({ path: e.path, keys: [fingerprintKey(e.blobId)] }); stats.fromGit++; continue; }
      if (stats.filesRead >= maxRead) { skipped++; continue; }
      const keys = await this.hashByReading(input.tree, e, stats);
      if (keys) hashed.push({ path: e.path, keys });
    }
    if (skipped) gaps.push(`fingerprint: ${skipped} C/C++ files not fingerprinted (more than ${maxRead} files to read)`);

    const matches = matchFingerprints(hashed, this.index, o.match);
    const components: IdentifiedComponent[] = [];
    const headers = input.headerLibraries ?? [];
    for (const m of matches) {
      const header = headers.find((h) => (h.ruleId ?? h.name) === m.library && (h.root.startsWith(m.root) || m.root.startsWith(h.root)) && h.root !== '');
      const where = m.root || '/';
      if (header) {
        // Only for a substantial copy (half of the release's files) and a header version the index knows: a newer
        // release than the index, or a few untouched contrib files (Chromium zlib's minizip), say nothing reliable.
        const known = this.index.libraries.find((l) => l.id === m.library)?.releases.some((r) => r.version === header.version) ?? false;
        if (known && header.version && m.version && header.version !== m.version && !m.candidates.includes(header.version) && m.confidence >= 0.5 && m.consistentFiles * 2 >= m.releaseFiles) {
          gaps.push(`fingerprint: ${m.library} at ${where}: version header says ${header.version}, but the files match ${describeCandidates(m.candidates)} (${m.consistentFiles}/${m.matchedFiles} files); a patched or partially updated copy`);
        }
        continue;
      }
      components.push(this.componentOf(m, input, threshold));
      if (m.version === null) {
        gaps.push(`fingerprint: ${m.library} at ${where} matches several releases equally (${describeCandidates(m.candidates)}); version not used for matching`);
      } else if (m.confidence < threshold) {
        gaps.push(`fingerprint: ${m.library} at ${where} best matches ${m.version} with confidence ${m.confidence.toFixed(2)} (${m.consistentFiles}/${m.matchedFiles} files); a patched copy, version not used for matching`);
      }
    }

    if (o.publicHashLookup && this.deps.determineVersion) {
      const known = new Set(components.map((c) => c.asset.location.manifestPath));
      for (const dir of input.unidentifiedDirs ?? []) {
        if (known.has(dir) || matches.some((m) => m.root.startsWith(dir) || dir.startsWith(m.root) && m.root !== '')) continue;
        const c = await this.lookupPublic(input, dir, entries, stats, gaps);
        if (c) components.push(c);
      }
    }

    this.deps.logger?.info('code fingerprints matched', {
      candidates: stats.candidates, from_git: stats.fromGit, files_read: stats.filesRead, bytes_read: stats.bytesRead,
      matches: matches.length, components: components.length, hashes_sent_public: stats.hashesSentPublic,
    });
    return { components: components.sort((a, b) => cmp(a.asset.location.manifestPath ?? '', b.asset.location.manifestPath ?? '') || cmp(a.asset.name, b.asset.name)), matches, coverageGaps: [...new Set(gaps)].sort(cmp), stats };
  }

  private async hashByReading(tree: CodeTree, e: CodeTreeEntry, stats: FingerprintScanStats): Promise<string[] | null> {
    try {
      const bytes = await tree.read(e.path);
      stats.filesRead++;
      stats.bytesRead += bytes.byteLength;
      return fileFingerprints(bytes);
    } catch (err) {
      this.deps.logger?.warn('fingerprint: file unreadable', { file: e.path, error: err instanceof Error ? err.name : 'unknown' });
      return null;
    }
  }

  private componentOf(m: FingerprintMatch, input: FingerprintScanInput, threshold: number): IdentifiedComponent {
    const matchable = m.version !== null && m.confidence >= threshold;
    const version = m.version ?? '';
    const primary = m.cpes[0];
    const purl = upstreamPurl(m.library, m.repo, version);
    const cpe = primary ? upstreamCpe(primary, matchable ? version : null) : undefined;
    const dev = isDev(m.root) || TEST_ONLY_NAMES.has(m.library);
    const asset: Asset = {
      id: assetId(input.tenantId, input.targetId, m.root, cpe ?? purl),
      tenantId: input.tenantId,
      kind: 'package',
      ecosystem: 'generic',
      purl,
      name: m.library,
      version,
      location: { targetId: input.targetId, manifestPath: m.root, direct: true, ...(dev ? { scope: 'development' as const } : {}) },
    };
    if (cpe) asset.cpe = cpe;
    if (primary) { asset.vendor = primary.vendor; asset.product = primary.product; }
    if (!matchable) asset.versionStatus = 'unresolved';
    return {
      asset,
      certainty: 'estimated',
      confidence: m.confidence,
      evidence: [{ path: m.root, how: 'fingerprint', detail: `${m.consistentFiles} of ${m.matchedFiles} ${m.library} files identical to ${m.version ?? describeCandidates(m.candidates)} (release has ${m.releaseFiles})` }],
      repo: m.repo,
      ...(m.commit && m.version ? { commit: m.commit } : {}),
    };
  }

  private async lookupPublic(input: FingerprintScanInput, dir: string, entries: readonly CodeTreeEntry[], stats: FingerprintScanStats, gaps: string[]): Promise<IdentifiedComponent | null> {
    const files: { path: string; md5Base64: string }[] = [];
    for (const e of entries) {
      if (!e.path.startsWith(dir) || files.length >= 5000) continue;
      try {
        const bytes = await input.tree.read(e.path);
        stats.filesRead++;
        stats.bytesRead += bytes.byteLength;
        files.push({ path: e.path.slice(dir.length), md5Base64: createHash('md5').update(bytes).digest('base64') });
      } catch { /* unreadable: skipped */ }
    }
    if (!files.length) return null;
    const name = dir.slice(0, -1).split('/').pop() ?? dir;
    let matches: DetermineVersionMatch[];
    try {
      stats.hashesSentPublic += files.length;
      matches = await this.deps.determineVersion!.determine({ name, files });
    } catch (e) {
      gaps.push(`fingerprint: public lookup for ${dir} failed (${e instanceof Error ? e.message : 'error'})`);
      return null;
    }
    const best = matches[0];
    if (!best || best.score < 0.5) return null;
    const rule = rulesByRepo(VENDORED_RULES).get(canonicalRepoUrl(best.repo));
    const id = rule?.id ?? name.toLowerCase();
    const version = best.version ?? '';
    const primary = rule?.cpes[0];
    const purl = upstreamPurl(id, best.repo, version || best.commit || '');
    const cpe = primary ? upstreamCpe(primary, null) : undefined;
    const asset: Asset = {
      id: assetId(input.tenantId, input.targetId, dir, cpe ?? purl),
      tenantId: input.tenantId, kind: 'package', ecosystem: 'generic', purl, name: id, version: version || best.commit || '',
      versionStatus: 'unresolved',
      location: { targetId: input.targetId, manifestPath: dir, direct: true, ...(isDev(dir) ? { scope: 'development' as const } : {}) },
    };
    if (cpe) asset.cpe = cpe;
    if (primary) { asset.vendor = primary.vendor; asset.product = primary.product; }
    gaps.push(`fingerprint: ${dir} identified by OSV determineversion as ${best.repo}${version ? ` ${version}` : ''} (score ${best.score.toFixed(2)}); estimated, matched by commit only`);
    return {
      asset, certainty: 'estimated', confidence: Math.round(best.score * 100) / 100,
      evidence: [{ path: dir, how: 'osv-determineversion', detail: `${files.length} file hashes, score ${best.score.toFixed(2)}` }],
      repo: best.repo, ...(best.commit ? { commit: best.commit } : {}),
    };
  }
}

/** Index from a JSON (or gzip'd JSON) buffer. */
export async function loadFingerprintIndex(bytes: Uint8Array): Promise<FingerprintIndex> {
  let data = bytes;
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
    const { gunzipSync } = await import('node:zlib');
    data = gunzipSync(bytes);
  }
  const doc = JSON.parse(new TextDecoder().decode(data)) as FingerprintIndex;
  new CompiledFingerprintIndex(doc); // validates format
  return doc;
}

/** File-backed index source (worker data directory, CLI bundled file, test index). */
export class FileFingerprintIndexSource {
  private cached?: Promise<FingerprintIndex>;
  constructor(private readonly path: string) {}
  load(): Promise<FingerprintIndex> {
    this.cached ??= import('node:fs/promises').then((fs) => fs.readFile(this.path)).then((b) => loadFingerprintIndex(new Uint8Array(b)));
    return this.cached;
  }
}
