/**
 * Native and managed executables (.so/.dll/.dylib/.node/.exe and extension-less executables):
 *  - Go: the build info blob ("\xff Go buildinf:", Go >= 1.18 inline format): toolchain + every module, exact;
 *  - Rust: cargo-auditable's `.dep-v0` section (ELF, PE, Mach-O): zlib-compressed JSON of the crate graph, exact;
 *  - .NET assemblies (PE with a CLR header): the version resource's name and ProductVersion -> NuGet, estimated;
 *  - native libraries: PE version resources (ProductName/ProductVersion) and version strings the library itself embeds
 *    ("OpenSSL 3.0.13 30 Jan 2024", "inflate 1.3.1 Copyright", "libpng version 1.6.43"), estimated.
 * Pure: bytes in, findings out. Only short identification strings are extracted; nothing else is kept.
 */
import { inflateSync } from 'node:zlib';
import { purlSegment } from '../vendored/components.js';
import { VENDORED_RULES, type CpeId } from '../vendored/rules.js';
import type { BinaryFinding, BinaryIdentification } from './types.js';

export type ExecutableFormat = 'elf' | 'pe' | 'macho' | null;

export function executableFormat(b: Uint8Array): ExecutableFormat {
  if (b.length < 64) return null;
  if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return 'elf';
  if (b[0] === 0x4d && b[1] === 0x5a) return 'pe';
  const m = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
  if (m === 0xcffaedfe || m === 0xcefaedfe || m === 0xfeedfacf || m === 0xfeedface) return 'macho';
  return null;
}

const view = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, b.byteLength);
const latin1 = (b: Uint8Array) => Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString('latin1');
const buf = (b: Uint8Array) => Buffer.from(b.buffer, b.byteOffset, b.byteLength);

export interface Section { name: string; offset: number; size: number }

/** Section table of an ELF, PE or thin Mach-O 64 file (empty when malformed). */
export function sections(b: Uint8Array): Section[] {
  try {
    const fmt = executableFormat(b);
    if (fmt === 'elf') return elfSections(b);
    if (fmt === 'pe') return peInfo(b)?.sections ?? [];
    if (fmt === 'macho') return machoSections(b);
  } catch { /* malformed */ }
  return [];
}

function cstr(b: Uint8Array, at: number, max = 256): string {
  let end = at;
  while (end < b.length && end - at < max && b[end] !== 0) end++;
  return latin1(b.subarray(at, end));
}

function elfSections(b: Uint8Array): Section[] {
  const dv = view(b);
  const is64 = b[4] === 2, le = b[5] === 1;
  const n = (o: number, size: 2 | 4 | 8) => (size === 2 ? dv.getUint16(o, le) : size === 4 ? dv.getUint32(o, le) : Number(dv.getBigUint64(o, le)));
  const shoff = is64 ? n(0x28, 8) : n(0x20, 4);
  const shentsize = n(is64 ? 0x3a : 0x2e, 2), shnum = n(is64 ? 0x3c : 0x30, 2), shstrndx = n(is64 ? 0x3e : 0x32, 2);
  if (!shoff || shoff + shnum * shentsize > b.length || shstrndx >= shnum) return [];
  const hdr = (i: number) => {
    const o = shoff + i * shentsize;
    return is64 ? { name: n(o, 4), offset: n(o + 0x18, 8), size: n(o + 0x20, 8) } : { name: n(o, 4), offset: n(o + 0x10, 4), size: n(o + 0x14, 4) };
  };
  const strtab = hdr(shstrndx);
  const out: Section[] = [];
  for (let i = 0; i < shnum; i++) {
    const h = hdr(i);
    out.push({ name: cstr(b, strtab.offset + h.name), offset: h.offset, size: h.size });
  }
  return out;
}

export interface PeInfo { sections: Section[]; clr: boolean }

export function peInfo(b: Uint8Array): PeInfo | null {
  const dv = view(b);
  const pe = dv.getUint32(0x3c, true);
  if (pe + 24 > b.length || dv.getUint32(pe, true) !== 0x00004550) return null;
  const nsec = dv.getUint16(pe + 6, true), optSize = dv.getUint16(pe + 20, true);
  const opt = pe + 24;
  const magic = dv.getUint16(opt, true);
  const dirs = magic === 0x20b ? opt + 112 : opt + 96;
  const ndirs = dv.getUint32(magic === 0x20b ? opt + 108 : opt + 92, true);
  const clr = ndirs > 14 && dirs + 14 * 8 + 8 <= b.length && dv.getUint32(dirs + 14 * 8, true) !== 0;
  const out: Section[] = [];
  const table = opt + optSize;
  for (let i = 0; i < nsec; i++) {
    const o = table + i * 40;
    if (o + 40 > b.length) break;
    out.push({ name: cstr(b, o, 8), offset: dv.getUint32(o + 20, true), size: dv.getUint32(o + 16, true) });
  }
  return { sections: out, clr };
}

function machoSections(b: Uint8Array): Section[] {
  const dv = view(b);
  const le = b[0] === 0xcf || b[0] === 0xce;
  const is64 = b[0] === 0xcf || b[3] === 0xcf;
  const ncmds = dv.getUint32(16, le);
  let p = is64 ? 32 : 28;
  const out: Section[] = [];
  for (let i = 0; i < ncmds && p + 8 <= b.length; i++) {
    const cmd = dv.getUint32(p, le), size = dv.getUint32(p + 4, le);
    if (cmd === 0x19 && is64) {
      const nsects = dv.getUint32(p + 64, le);
      for (let s = 0; s < nsects; s++) {
        const o = p + 72 + s * 80;
        if (o + 80 > b.length) break;
        out.push({ name: `${cstr(b, o + 16, 16)},${cstr(b, o, 16)}`, offset: dv.getUint32(o + 48, le), size: Number(dv.getBigUint64(o + 40, le)) });
      }
    }
    if (size < 8) break;
    p += size;
  }
  return out;
}

// ------------------------------------------------------------------ Go
const GO_MAGIC = Buffer.from('\xff Go buildinf:', 'latin1');

function uvarint(b: Uint8Array, at: number): [number, number] | null {
  let x = 0, s = 0;
  for (let i = at; i < Math.min(b.length, at + 10); i++) {
    const c = b[i]!;
    x += (c & 0x7f) * 2 ** s;
    if (c < 0x80) return [x, i + 1];
    s += 7;
  }
  return null;
}

export interface GoBuildInfo { goVersion: string; main?: string; deps: { path: string; version: string }[] }

/** Go >= 1.18 build info. null: not a Go binary; 'old': pre-1.18 pointer format (not read). */
export function readGoBuildInfo(b: Uint8Array): GoBuildInfo | 'old' | null {
  const at = buf(b).indexOf(GO_MAGIC);
  if (at < 0 || at + 32 > b.length) return null;
  const flags = b[at + 15]!;
  if ((flags & 2) === 0) return 'old';
  const v = uvarint(b, at + 32);
  if (!v) return null;
  const goVersion = latin1(b.subarray(v[1], v[1] + v[0]));
  const m = uvarint(b, v[1] + v[0]);
  let mod = m ? latin1(b.subarray(m[1], m[1] + m[0])) : '';
  if (mod.length >= 33 && mod[mod.length - 17] === '\n') mod = mod.slice(16, -16);
  const deps: { path: string; version: string }[] = [];
  let main: string | undefined;
  for (const line of mod.split('\n')) {
    const f = line.split('\t');
    if (f[0] === 'path' && f[1]) main = f[1];
    else if (f[0] === 'dep' && f[1] && f[2]) deps.push({ path: f[1], version: f[2] });
    else if (f[0] === '=>' && deps.length && f[1]) {
      // replacement of the previous dep: a local path replacement (no version) leaves it unknown
      deps[deps.length - 1] = { path: f[1], version: f[2] ?? '' };
    }
  }
  return { goVersion, ...(main ? { main } : {}), deps };
}

function goFindings(info: GoBuildInfo): BinaryFinding[] {
  const out: BinaryFinding[] = [];
  const gv = /^go(\d+\.\d+(?:\.\d+)?)/.exec(info.goVersion)?.[1];
  if (gv) out.push({ ecosystem: 'go', name: 'stdlib', version: gv, purl: `pkg:golang/stdlib@${gv}`, certainty: 'exact', how: 'go:buildinfo', matchable: true });
  for (const d of info.deps) {
    const ok = /^v\d/.test(d.version);
    out.push({
      ecosystem: 'go', name: d.path, version: d.version, purl: `pkg:golang/${d.path.split('/').map(purlSegment).join('/')}${d.version ? `@${purlSegment(d.version)}` : ''}`,
      certainty: 'exact', how: 'go:buildinfo', matchable: ok,
    });
  }
  return out;
}

// ------------------------------------------------------------------ Rust (cargo-auditable)
interface AuditablePackage { name?: unknown; version?: unknown; source?: unknown; kind?: unknown; root?: unknown }

export function readCargoAuditable(b: Uint8Array): { name: string; version: string; source: string; build: boolean }[] | null {
  const s = sections(b).find((x) => x.name === '.dep-v0' || x.name === '__DATA,.dep-v0' || x.name.endsWith(',.dep-v0'));
  if (!s || s.offset + s.size > b.length || s.size === 0) return null;
  let json: unknown;
  try { json = JSON.parse(inflateSync(b.subarray(s.offset, s.offset + s.size), { maxOutputLength: 8 * 1024 * 1024 }).toString('utf8')); } catch { return null; }
  const pkgs = (json as { packages?: unknown }).packages;
  if (!Array.isArray(pkgs)) return null;
  return (pkgs as AuditablePackage[])
    .filter((p) => typeof p.name === 'string' && typeof p.version === 'string' && p.root !== true)
    .map((p) => ({ name: p.name as string, version: p.version as string, source: typeof p.source === 'string' ? p.source : 'crates.io', build: p.kind === 'build' }));
}

// ------------------------------------------------------------------ PE version resource
const VS_INFO = Buffer.from('VS_VERSION_INFO', 'utf16le');

export interface PeVersionInfo { fileVersion?: string; strings: Record<string, string> }

export function readPeVersionInfo(b: Uint8Array): PeVersionInfo | null {
  const bb = buf(b);
  const at = bb.lastIndexOf(VS_INFO);
  if (at < 0) return null;
  const out: PeVersionInfo = { strings: {} };
  const sig = bb.indexOf(Buffer.from([0xbd, 0x04, 0xef, 0xfe]), at);
  if (sig > 0 && sig - at < 64 && sig + 16 <= b.length) {
    const dv = view(b);
    const ms = dv.getUint32(sig + 8, true), ls = dv.getUint32(sig + 12, true);
    out.fileVersion = `${ms >>> 16}.${ms & 0xffff}.${ls >>> 16}.${ls & 0xffff}`;
  }
  const end = Math.min(b.length, at + 64 * 1024);
  for (const key of ['ProductName', 'ProductVersion', 'FileVersion', 'OriginalFilename', 'InternalName', 'CompanyName', 'FileDescription', 'Assembly Version']) {
    const k = bb.indexOf(Buffer.from(`${key}\0`, 'utf16le'), at);
    if (k < 0 || k > end) continue;
    let p = k + (key.length + 1) * 2;
    while (p + 1 < end && b[p] === 0 && b[p + 1] === 0) p += 2;
    let q = p;
    while (q + 1 < end && !(b[q] === 0 && b[q + 1] === 0) && q - p < 512) q += 2;
    const v = bb.subarray(p, q).toString('utf16le').trim();
    if (v && /^[\x20-\x7e -ɏ]+$/.test(v)) out.strings[key] = v;
  }
  return out;
}

// ------------------------------------------------------------------ native libraries
export interface NativeLibraryRule {
  id: string;
  /** Version strings the library embeds itself; group 1 = version. */
  strings: readonly RegExp[];
  /** PE ProductName / FileDescription that names the library. */
  productName?: RegExp;
}

export const NATIVE_LIBRARY_RULES: readonly NativeLibraryRule[] = [
  { id: 'openssl', strings: [/OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:-[a-z]+)? +\d{1,2} [A-Z][a-z]{2} \d{4}/g], productName: /^OpenSSL\b/i },
  { id: 'zlib', strings: [/(?:deflate|inflate) (\d+\.\d+\.\d+(?:\.\d+)?) Copyright \d{4}/g], productName: /^zlib\b/i },
  { id: 'libpng', strings: [/libpng version (\d+\.\d+\.\d+)/g], productName: /^libpng\b/i },
  { id: 'curl', strings: [/\blibcurl\/(\d+\.\d+\.\d+)\b/g], productName: /^(the )?(lib)?curl\b/i },
  { id: 'expat', strings: [/\bexpat_(\d+\.\d+\.\d+)\b/g], productName: /^(lib)?expat\b/i },
  { id: 'mbedtls', strings: [/\b[Mm]bed TLS (\d+\.\d+\.\d+)\b/g] },
  { id: 'libjpeg-turbo', strings: [/libjpeg-turbo version (\d+\.\d+\.\d+)/g] },
  { id: 'ffmpeg', strings: [/FFmpeg version n?(\d+\.\d+(?:\.\d+)?)\b/g], productName: /^FFmpeg\b/i },
  { id: 'sqlite', strings: [], productName: /^SQLite\b/i },
  { id: 'libxml2', strings: [], productName: /^libxml2?\b/i },
];

const NATIVE_CPES: Record<string, CpeId> = { ffmpeg: { vendor: 'ffmpeg', product: 'ffmpeg' } };
function cpeFor(id: string): CpeId | undefined {
  return VENDORED_RULES.find((r) => r.id === id)?.cpes[0] ?? NATIVE_CPES[id];
}

function nativeFinding(id: string, version: string, how: string): BinaryFinding {
  const cpe = cpeFor(id);
  return { ecosystem: 'generic', name: id, version, purl: `pkg:generic/${purlSegment(id)}@${purlSegment(version)}`, ...(cpe ? { cpe } : {}), certainty: 'estimated', how, matchable: /^\d+(\.\d+)+[a-z]{0,2}$/.test(version) };
}

/** Version strings of known libraries, at most one finding per (library, version). */
export function nativeVersionStrings(b: Uint8Array, maxBytes = 64 * 1024 * 1024): BinaryFinding[] {
  const text = latin1(b.subarray(0, Math.min(b.length, maxBytes)));
  const seen = new Set<string>();
  const out: BinaryFinding[] = [];
  for (const rule of NATIVE_LIBRARY_RULES) {
    for (const rx of rule.strings) {
      rx.lastIndex = 0;
      for (let m = rx.exec(text); m; m = rx.exec(text)) {
        const k = `${rule.id}@${m[1]}`;
        if (seen.has(k)) continue;
        seen.add(k);
        out.push(nativeFinding(rule.id, m[1]!, 'strings'));
      }
    }
  }
  return out;
}

const cleanDotnetVersion = (v: string) => v.replace(/\+.*$/, '').trim();

export function identifyExecutable(path: string, b: Uint8Array): BinaryIdentification {
  const fmt = executableFormat(b);
  if (!fmt) return { findings: [], gaps: [] };
  const findings: BinaryFinding[] = [];
  const gaps: string[] = [];
  const go = readGoBuildInfo(b);
  if (go === 'old') gaps.push(`binary: ${path} is a Go binary built before Go 1.18; its modules are not read`);
  else if (go) findings.push(...goFindings(go));
  const rust = readCargoAuditable(b);
  if (rust) {
    for (const p of rust) {
      if (p.source !== 'crates.io') continue;
      findings.push({ ecosystem: 'cargo', name: p.name, version: p.version, purl: `pkg:cargo/${purlSegment(p.name)}@${purlSegment(p.version)}`, certainty: 'exact', how: 'rust:cargo-auditable', matchable: true, ...(p.build ? { scope: 'build' as const } : {}) });
    }
  } else if (!go && fmt === 'elf' && buf(b).indexOf('/rustc/') >= 0 && buf(b).indexOf('.cargo/registry') >= 0) {
    gaps.push(`binary: ${path} is a Rust binary without cargo-auditable data; its crates are not read`);
  }
  if (fmt === 'pe') {
    const pe = (() => { try { return peInfo(b); } catch { return null; } })();
    const vi = readPeVersionInfo(b);
    if (pe?.clr) {
      const s = vi?.strings ?? {};
      const name = (s['OriginalFilename'] ?? s['InternalName'] ?? path.slice(path.lastIndexOf('/') + 1)).replace(/\.(dll|exe)$/i, '');
      const version = cleanDotnetVersion(s['ProductVersion'] ?? s['FileVersion'] ?? '');
      if (/\.NET Framework/i.test(s['ProductName'] ?? '')) { /* framework assembly, not a package */ } else if (name && version) {
        findings.push({
          ecosystem: 'nuget', name, version, purl: `pkg:nuget/${purlSegment(name)}@${purlSegment(version)}`, certainty: 'estimated', how: 'dotnet:version-resource',
          matchable: /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version),
        });
      } else {
        gaps.push(`binary: ${path} is a .NET assembly without a version resource; not matched`);
      }
      return { findings, gaps };
    }
    const product = vi?.strings['ProductName'] ?? vi?.strings['FileDescription'];
    const version = vi?.strings['ProductVersion'] ?? vi?.strings['FileVersion'];
    if (product && version) {
      const rule = NATIVE_LIBRARY_RULES.find((r) => r.productName?.test(product));
      const v = /^\d+(?:[.,]\s*\d+)+/.exec(version)?.[0]?.replace(/,\s*/g, '.');
      if (rule && v) findings.push(nativeFinding(rule.id, v.replace(/^(\d+\.\d+\.\d+)\.0$/, '$1'), 'pe:version-resource'));
    }
  }
  if (!go && !rust) {
    for (const f of nativeVersionStrings(b)) if (!findings.some((x) => x.name === f.name && x.version === f.version)) findings.push(f);
  }
  return { findings, gaps };
}
