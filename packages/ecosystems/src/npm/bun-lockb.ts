/**
 * bun.lockb (binary Bun lockfile, the default until Bun 1.2) reader. Pure: the bytes are decoded, Bun is never
 * executed. Layout from Bun's `src/install/lockfile.zig` (`Lockfile.Serializer`, format v2, Bun 0.1.7 to 1.1.x):
 *
 *   header   "#!/usr/bin/env bun\nbun-lockfile-format-v0\n" (42 bytes), u32 format version, 32-byte meta hash,
 *            u64 end position
 *   packages u64 count, u64 alignment (8), u64 field count (8, or 7 before Bun 0.6.8 without `scripts`), u64 begin,
 *            u64 end, then one array per field in declaration order (structure of arrays):
 *            name String(8) | name_hash u64 | resolution Resolution(64) | dependencies Slice(8) | resolutions Slice(8)
 *            | meta Meta(88) | bin Bin(20) | scripts Scripts(49)
 *   buffers  six arrays, each `u64 start, u64 end, "\n<Type> N sizeof, A alignof\n"`, padding, data:
 *            trees, hoisted dependencies (u32), resolutions (u32 package ids), dependencies (26-byte records),
 *            extern strings, string bytes
 *
 * A `String` is 8 bytes: inline (up to 8 bytes, NUL-padded) when the top bit of byte 7 is clear, otherwise
 * `{ off: u32, len: u31 }` into the string bytes. A `Resolution` is a u8 tag, 7 padding bytes and a 56-byte union; for
 * npm (tag 2) the union is `{ url: String, version: { major, minor, patch: u32, pad: u32, pre, build: ExternalString } }`.
 * Every size is validated against the file; anything unexpected is a ManifestParseError (a named gap), never a guess.
 */
import { ManifestParseError } from './errors.js';
import type { DepField, GraphImporter, GraphNode, LockGraph, RootDep } from './lockfiles.js';

const HEADER = '#!/usr/bin/env bun\nbun-lockfile-format-v0\n';
const SUPPORTED_FORMATS: ReadonlySet<number> = new Set([2]);
/** Bytes per package for 8 fields (with scripts) and 7 fields (Bun < 0.6.8). */
const PACKAGE_BYTES: Record<number, number> = { 8: 253, 7: 204 };
/** Byte offset of each field array, in units of the package count. */
const FIELD = { name: 0, resolution: 16, dependencies: 80, resolutions: 88 } as const;
const DEPENDENCY_BYTES = 26;
const INVALID_ID = 0xffffffff;

const TAG = { root: 1, npm: 2, folder: 4, localTarball: 8, github: 16, gitlab: 24, git: 32, symlink: 64, workspace: 72, remoteTarball: 80 } as const;
/** Dependency.Behavior bits (packed u8, bit 0 unused). */
const BEHAVIOR = { optional: 0x04, dev: 0x08, peer: 0x10 } as const;

/** Raw bytes of a bun.lockb, from a Uint8Array or a string read with the 'latin1' (binary) encoding. */
export function bunLockbBytes(lockPath: string, content: string | Uint8Array): Uint8Array {
  if (typeof content !== 'string') return content;
  const out = new Uint8Array(content.length);
  for (let i = 0; i < content.length; i++) {
    const c = content.charCodeAt(i);
    // A code point above 0xFF (or U+FFFD) means the file was decoded as UTF-8: its bytes are lost.
    if (c > 0xff) throw new ManifestParseError(lockPath, 'bun.lockb is binary: read it as bytes or with the latin1 encoding');
    out[i] = c;
  }
  return out;
}

class Reader {
  private readonly view: DataView;
  constructor(readonly bytes: Uint8Array, private readonly lockPath: string) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  fail(reason: string): never {
    throw new ManifestParseError(this.lockPath, `unsupported bun.lockb: ${reason}`);
  }
  check(pos: number, len: number): void {
    if (!Number.isSafeInteger(pos) || pos < 0 || len < 0 || pos + len > this.bytes.length) this.fail('truncated');
  }
  u8(pos: number): number {
    this.check(pos, 1);
    return this.bytes[pos]!;
  }
  u32(pos: number): number {
    this.check(pos, 4);
    return this.view.getUint32(pos, true);
  }
  u64(pos: number): number {
    this.check(pos, 8);
    const v = this.view.getBigUint64(pos, true);
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) this.fail('offset out of range');
    return Number(v);
  }
  ascii(pos: number, len: number): string {
    this.check(pos, len);
    let s = '';
    for (let i = 0; i < len; i++) s += String.fromCharCode(this.bytes[pos + i]!);
    return s;
  }
}

interface Buffers {
  resolutions: { start: number; count: number };
  dependencies: { start: number; count: number };
  strings: Uint8Array;
}

function readBuffers(r: Reader, pos: number): Buffers {
  // Element type and size of the six buffers, in file order.
  const expected: [RegExp, number | null][] = [
    [/Tree/, null], [/^u32$/, 4], [/^u32$/, 4], [/^\[26\]u8$/, DEPENDENCY_BYTES], [/ExternalString/, 16], [/^u8$/, 1],
  ];
  const arrays: { start: number; end: number }[] = [];
  for (const [type, size] of expected) {
    const start = r.u64(pos);
    const end = r.u64(pos + 8);
    if (end < start || start < pos + 16) r.fail('invalid buffer range');
    r.check(start, end - start);
    const prefix = /\n<([^>\n]*)> (\d+) sizeof, \d+ alignof\n/.exec(r.ascii(pos + 16, Math.min(start - pos - 16, 256)));
    if (!prefix || !type.test(prefix[1]!.replace(/^.*\./, '')) || (size !== null && Number(prefix[2]) !== size)) r.fail('unexpected buffer layout');
    if (size && (end - start) % size !== 0) r.fail('misaligned buffer');
    arrays.push({ start, end });
    pos = end;
  }
  const [, , res, deps, , str] = arrays as [unknown, unknown, { start: number; end: number }, { start: number; end: number }, unknown, { start: number; end: number }];
  return {
    resolutions: { start: res.start, count: (res.end - res.start) / 4 },
    dependencies: { start: deps.start, count: (deps.end - deps.start) / DEPENDENCY_BYTES },
    strings: r.bytes.subarray(str.start, str.end),
  };
}

const utf8 = new TextDecoder('utf-8', { fatal: false });

/** Decodes a Bun `String` (8 bytes at `pos`). */
function readString(r: Reader, strings: Uint8Array, pos: number): string {
  r.check(pos, 8);
  const b = r.bytes;
  if ((b[pos + 7]! & 0x80) === 0) {
    let n = 0;
    while (n < 8 && b[pos + n] !== 0) n++;
    return utf8.decode(b.subarray(pos, pos + n));
  }
  const off = r.u32(pos);
  const len = r.u32(pos + 4) & 0x7fffffff;
  if (off + len > strings.length) r.fail('string out of range');
  return utf8.decode(strings.subarray(off, off + len));
}

/** bun.lockb -> lockfile graph (nodes = installed packages, importers = root + workspace packages). */
export function bunLockbGraph(lockPath: string, content: string | Uint8Array): LockGraph {
  const r: Reader = new Reader(bunLockbBytes(lockPath, content), lockPath);
  if (r.bytes.length < HEADER.length + 4 || r.ascii(0, HEADER.length) !== HEADER) r.fail('not a bun.lockb file');
  const format = r.u32(HEADER.length);
  if (!SUPPORTED_FORMATS.has(format)) r.fail(`format version ${format}`);
  let pos = HEADER.length + 4 + 32; // format + meta hash
  const fileEnd = r.u64(pos);
  if (fileEnd > r.bytes.length) r.fail('truncated');
  pos += 8;
  const count = r.u64(pos);
  const alignment = r.u64(pos + 8);
  const fields = r.u64(pos + 16);
  const begin = r.u64(pos + 24);
  const end = r.u64(pos + 32);
  const perPackage = PACKAGE_BYTES[fields];
  if (alignment !== 8 || !perPackage) r.fail('unexpected package table layout');
  if (count < 1 || count > 0xfffffffe || begin < pos + 40 || end - begin !== count * perPackage) r.fail('package table size mismatch');
  r.check(begin, end - begin);
  const buf = readBuffers(r, end);
  const at = (field: keyof typeof FIELD, i: number, size: number) => begin + FIELD[field] * count + i * size;

  const nodes = new Map<string, GraphNode>();
  const importerPaths = new Map<number, string>();
  const str = (p: number) => readString(r, buf.strings, p);
  for (let i = 0; i < count; i++) {
    const name = str(at('name', i, 8));
    const res = at('resolution', i, 64);
    const tag = r.u8(res);
    const value = res + 8;
    if (tag === TAG.root) { importerPaths.set(i, ''); continue; }
    if (tag === TAG.workspace) { importerPaths.set(i, str(value).replace(/\\/g, '/').replace(/^\.\//, '')); continue; }
    if (!name) continue;
    if (tag === TAG.npm) {
      const v = `${r.u32(value + 8)}.${r.u32(value + 12)}.${r.u32(value + 16)}`;
      const pre = str(value + 24);
      const build = str(value + 40);
      nodes.set(String(i), { name, version: `${v}${pre ? `-${pre}` : ''}${build ? `+${build}` : ''}`, children: new Set() });
    } else if (tag === TAG.github || tag === TAG.gitlab || tag === TAG.git) {
      // Repository { owner, repo, committish, resolved, package_name }.
      const owner = str(value);
      const repo = str(value + 8);
      const ref = str(value + 24) || str(value + 16);
      const proto = tag === TAG.github ? 'github' : tag === TAG.gitlab ? 'gitlab' : 'git';
      nodes.set(String(i), { name, version: `${proto}:${owner ? `${owner}/` : ''}${repo}${ref ? `#${ref}` : ''}`, children: new Set(), nonRegistry: true });
    } else if (tag === TAG.remoteTarball) {
      nodes.set(String(i), { name, version: str(value), children: new Set(), nonRegistry: true });
    }
    // folder, symlink, local tarball: local first-party sources, never packages.
  }

  const dependenciesOf = (i: number): { node: string; field: DepField; constraint: string }[] => {
    const off = r.u32(at('dependencies', i, 8));
    const len = r.u32(at('dependencies', i, 8) + 4);
    const roff = r.u32(at('resolutions', i, 8));
    const rlen = r.u32(at('resolutions', i, 8) + 4);
    if (off + len > buf.dependencies.count || roff + rlen > buf.resolutions.count || len !== rlen) r.fail('dependency slice out of range');
    const out: { node: string; field: DepField; constraint: string }[] = [];
    for (let k = 0; k < len; k++) {
      const id = r.u32(buf.resolutions.start + (roff + k) * 4);
      if (id === INVALID_ID || !nodes.has(String(id))) continue;
      const d = buf.dependencies.start + (off + k) * DEPENDENCY_BYTES;
      const behavior = r.u8(d + 16);
      const field: DepField = behavior & BEHAVIOR.dev ? 'devDependencies' : behavior & BEHAVIOR.optional ? 'optionalDependencies'
        : behavior & BEHAVIOR.peer ? 'peerDependencies' : 'dependencies';
      out.push({ node: String(id), field, constraint: str(d + 18) });
    }
    return out;
  };

  for (const [k, n] of nodes) for (const d of dependenciesOf(Number(k))) if (d.node !== k) n.children.add(d.node);
  const importers: GraphImporter[] = [];
  for (const [i, path] of [...importerPaths].sort((a, b) => (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : a[0] - b[0]))) {
    const deps: RootDep[] = dependenciesOf(i);
    importers.push({ path, deps });
  }
  return { nodes, importers };
}
