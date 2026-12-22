/**
 * WP-132 build-script install detection: shared types and the upstream-reference helpers (git URL + tag/commit, or a
 * download URL) every reader uses. Pure.
 */
import type { Distro, Ecosystem } from '@cvecatcher/contracts';
import type { Certainty } from '../vendored/components.js';
import { canonicalRepoUrl, rulesByRepo, VENDORED_RULES, type CpeId, type VendoredRule } from '../vendored/rules.js';

/** One install a build script performs. */
export interface BuildInstall {
  /** Script the install was read from (repo-relative). */
  file: string;
  /** 1-based line of the instruction. */
  line: number;
  /** e.g. "dockerfile:pip", "cmake:FetchContent", "meson:wrap-file", "flatpak:module", "gitmodules". */
  how: string;
  ecosystem: Ecosystem;
  name: string;
  /** Version as declared or derived; '' when only a commit (or nothing) is known. */
  version: string;
  certainty: Certainty;
  /** False: never matched by version (range, unpinned, commit only). */
  matchable: boolean;
  /** 'range' for constraints like `pip install "x>=1"`. */
  versionStatus?: 'range' | 'unresolved';
  purl: string;
  cpe?: CpeId;
  repo?: string;
  commit?: string;
  /** apk/deb: the distro of the stage's base image. */
  distro?: Distro;
  scope?: 'build' | 'development';
}

/** The "build-script install detection" contract: one script's text -> installs and gaps. Pure. */
export interface BuildScriptReader {
  /** Cheap path test. */
  accepts(path: string): boolean;
  read(path: string, content: string): { installs: BuildInstall[]; gaps: string[] };
}

export const COMMIT = /^[0-9a-f]{40}$/i;
const NAME_ALIASES: Record<string, string> = { libcurl: 'curl', libz: 'zlib', libexpat: 'expat', 'mbed-tls': 'mbedtls', mbedtls: 'mbedtls', libssl: 'openssl', jpeg: 'libjpeg-turbo', libjpeg: 'libjpeg-turbo', pcre: 'pcre2', zstandard: 'zstd' };

export function ruleForName(name: string): VendoredRule | undefined {
  const n = name.toLowerCase();
  const id = NAME_ALIASES[n] ?? n;
  return VENDORED_RULES.find((r) => r.id === id);
}

/** NVD CPEs of libraries that have no vendored-header rule (so no VendoredRule carries them). */
export const EXTRA_CPES: Readonly<Record<string, CpeId>> = {
  ffmpeg: { vendor: 'ffmpeg', product: 'ffmpeg' },
  libtheora: { vendor: 'xiph', product: 'libtheora' },
  theora: { vendor: 'xiph', product: 'libtheora' },
  cjson: { vendor: 'cjson_project', product: 'cjson' },
  libvpx: { vendor: 'webmproject', product: 'libvpx' },
  luajit: { vendor: 'luajit', product: 'luajit' },
  librist: { vendor: 'videolan', product: 'librist' },
  vlc: { vendor: 'videolan', product: 'vlc_media_player' },
};

/** Library id and CPE for a declared name: vendored rule first, then EXTRA_CPES. */
export function identityForName(name: string): { id: string; cpe?: CpeId } | undefined {
  const rule = ruleForName(name);
  if (rule) return { id: rule.id, ...(rule.cpes[0] ? { cpe: rule.cpes[0] } : {}) };
  const n = name.toLowerCase();
  return EXTRA_CPES[n] ? { id: n === 'theora' ? 'libtheora' : n, cpe: EXTRA_CPES[n] } : undefined;
}

let byRepo: Map<string, VendoredRule> | undefined;
export function ruleForRepo(url: string): VendoredRule | undefined {
  byRepo ??= rulesByRepo(VENDORED_RULES);
  return byRepo.get(canonicalRepoUrl(url));
}

/** owner/repo of a GitHub URL (https, git@, gh: shorthand), lowercased. */
export function githubSlug(url: string): { owner: string; repo: string } | null {
  const m = /^(?:git\+)?(?:https?:\/\/|git:\/\/|ssh:\/\/git@|git@)?(?:www\.)?github\.com[/:]([^/\s]+)\/([^/\s#?]+?)(?:\.git)?(?:\/.*)?$/i.exec(url.trim())
    ?? /^gh:([^/\s]+)\/([^/@\s#]+)/i.exec(url.trim());
  return m ? { owner: m[1]!.toLowerCase(), repo: m[2]!.toLowerCase() } : null;
}

/** Version from a release tag: rule-specific first, then common shapes (v1.2.3, name-1.2.3, name-1_2_3, R_2_6_2). */
export function releaseVersionFromTag(tag: string, name?: string, rule?: VendoredRule): string | null {
  if (rule?.fromTag) { const v = rule.fromTag(tag); if (v) return v; }
  let t = tag.replace(/^refs\/tags\//, '');
  if (name) t = t.replace(new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[-_]`, 'i'), '');
  t = t.replace(/^(release|rel|version|ver)[-_]?/i, '').replace(/^[vVrR][-_]?(?=\d)/, '');
  if (/^\d+(_\d+)+$/.test(t)) t = t.replace(/_/g, '.');
  return /^\d+\.\d+(\.\d+)*([.-]?[A-Za-z0-9]+)*$/.test(t) ? t : null;
}

/** Name and version from an archive file name: "zlib-1.3.1.tar.gz" -> zlib / 1.3.1. */
export function nameVersionFromArchive(fileName: string): { name: string; version: string } | null {
  const base = fileName.replace(/\.(tar\.(gz|bz2|xz|zst)|tgz|tbz2?|txz|zip|7z|jar|whl|gem|deb|rpm|apk)$/i, '');
  if (base === fileName) return null;
  const m = /^([A-Za-z][A-Za-z0-9_+.]*?(?:-[A-Za-z][A-Za-z0-9_+]*)*)[-_]v?(\d+(?:[._]\d+)+[a-z]?(?:[-.](?:rc|beta|alpha)\d*)?)(?:[-_.](?:linux|darwin|windows|amd64|x86_64|arm64|aarch64|src|source|bin|release).*)?$/i.exec(base);
  return m ? { name: m[1]!, version: m[2]!.replace(/_/g, '.') } : null;
}

export interface UpstreamRef {
  name: string;
  version: string;
  certainty: Certainty;
  purl: string;
  cpe?: CpeId;
  repo?: string;
  commit?: string;
}

const enc = encodeURIComponent;

/** A URL without credentials (`user:token@`), query or fragment: what may be stored in a purl or `repo`. */
export function withoutCredentials(url: string): string {
  return url.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@?#]*@/i, '$1').replace(/[?#].*$/, '');
}

/** A git repository at a tag or commit. */
export function gitRef(rawUrl: string, ref: string | undefined, fallbackName?: string): UpstreamRef {
  const url = withoutCredentials(rawUrl);
  const gh = githubSlug(url);
  const rule = ruleForRepo(url) ?? (gh ? ruleForName(gh.repo) : undefined) ?? (fallbackName ? ruleForName(fallbackName) : undefined);
  const extra = rule ? undefined : identityForName(gh?.repo ?? '') ?? identityForName(fallbackName ?? '');
  const name = rule?.id ?? extra?.id ?? gh?.repo ?? fallbackName ?? url.replace(/\.git$/, '').split(/[/:]/).pop() ?? url;
  const commit = ref && COMMIT.test(ref) ? ref.toLowerCase() : undefined;
  const version = ref && !commit ? releaseVersionFromTag(ref, gh?.repo ?? name, rule) ?? '' : '';
  const purlVersion = version || commit || ref || '';
  const purl = gh ? `pkg:github/${enc(gh.owner)}/${enc(gh.repo)}${purlVersion ? `@${enc(purlVersion)}` : ''}` : `pkg:generic/${enc(name)}${purlVersion ? `@${enc(purlVersion)}` : ''}?vcs_url=${enc(url)}`;
  return {
    name, version, certainty: commit ? 'exact' : 'resolved', purl,
    ...(rule?.cpes[0] ? { cpe: rule.cpes[0] } : extra?.cpe ? { cpe: extra.cpe } : {}),
    repo: url.replace(/^git\+/, ''),
    ...(commit ? { commit } : {}),
  };
}

/** A download URL: GitHub release/archive/tag URLs become git refs; otherwise the archive file name. */
export function downloadRef(rawUrl: string): UpstreamRef | null {
  const url = withoutCredentials(rawUrl);
  const gh = /^https?:\/\/(?:www\.)?github\.com\/([^/]+)\/([^/]+)\/(?:releases\/download\/([^/]+)\/|archive\/(?:refs\/tags\/)?([^/]+?)(?:\.tar\.gz|\.zip|\.tgz)$)/i.exec(url)
    ?? /^https?:\/\/codeload\.github\.com\/([^/]+)\/([^/]+)\/(?:tar\.gz|zip)\/(?:refs\/tags\/)?()([^/?#]+)/i.exec(url);
  if (gh) {
    const tag = decodeURIComponent(gh[3] || gh[4] || '');
    const r = gitRef(`https://github.com/${gh[1]}/${gh[2]}`, tag || undefined);
    return r.version || r.commit ? r : null;
  }
  const file = decodeURIComponent(url.replace(/[?#].*$/, '').split('/').pop() ?? '');
  const nv = nameVersionFromArchive(file);
  if (!nv) return null;
  const known = identityForName(nv.name);
  const name = known?.id ?? nv.name.toLowerCase();
  return {
    name, version: nv.version, certainty: 'resolved',
    purl: `pkg:generic/${enc(name)}@${enc(nv.version)}?download_url=${enc(url)}`,
    ...(known?.cpe ? { cpe: known.cpe } : {}),
  };
}

/** True when a reference's version can be matched (a plain release version). */
export const plainVersion = (v: string) => /^\d+(\.\d+)+[a-z]?$/i.test(v);
