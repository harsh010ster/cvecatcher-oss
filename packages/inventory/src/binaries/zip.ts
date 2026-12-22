/**
 * Minimal, bounded ZIP reader (jar/war/ear, wheel/egg, nupkg). Reads the central directory, then only the entries
 * asked for. Defends against zip bombs: per-entry and total (shared across nested archives) inflate limits, each local header read once, entry count limit. No zip64 entries
 * (reported as unreadable by returning null), no encryption.
 */
import { inflateRawSync } from 'node:zlib';

export interface ZipEntry {
  name: string;
  method: number;
  compressedSize: number;
  size: number;
  offset: number;
}

export interface ZipLimits {
  maxEntries?: number;
  /** Largest uncompressed entry we inflate. Default 64 MiB. */
  maxEntryBytes?: number;
  /**
   * Total bytes all reads may inflate (default 256 MiB). Pass one object to several readers (nested jars) to share it:
   * a small archive whose many directory entries point at the same compressed data cannot inflate without bound.
   */
  budget?: { remaining: number };
}

export const DEFAULT_ZIP_TOTAL_BYTES = 256 * 1024 * 1024;

const u16 = (b: Uint8Array, o: number) => b[o]! | (b[o + 1]! << 8);
const u32 = (b: Uint8Array, o: number) => (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;

export function isZip(b: Uint8Array): boolean {
  return b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 || b[2] === 5) && (b[3] === 4 || b[3] === 6);
}

export class ZipReader {
  readonly entries: ZipEntry[];
  private readonly maxEntryBytes: number;
  private readonly budget: { remaining: number };
  /** Local headers already read: overlapping central-directory entries are read once. */
  private readonly readOffsets = new Set<number>();
  private readonly utf8 = new TextDecoder('utf-8', { fatal: false });

  /** Throws on a structurally broken archive. */
  constructor(private readonly buf: Uint8Array, limits: ZipLimits = {}) {
    this.maxEntryBytes = limits.maxEntryBytes ?? 64 * 1024 * 1024;
    this.budget = limits.budget ?? { remaining: DEFAULT_ZIP_TOTAL_BYTES };
    const maxEntries = limits.maxEntries ?? 200_000;
    let eocd = -1;
    for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 0xffff); i--) {
      if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 5 && buf[i + 3] === 6) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('zip: no end of central directory');
    const count = u16(buf, eocd + 10);
    let p = u32(buf, eocd + 16);
    if (count > maxEntries) throw new Error('zip: too many entries');
    if (p === 0xffffffff) throw new Error('zip: zip64 not supported');
    const entries: ZipEntry[] = [];
    for (let i = 0; i < count; i++) {
      if (p + 46 > buf.length || u32(buf, p) !== 0x02014b50) throw new Error('zip: bad central directory');
      const nameLen = u16(buf, p + 28), extraLen = u16(buf, p + 30), commentLen = u16(buf, p + 32);
      const name = this.utf8.decode(buf.subarray(p + 46, p + 46 + nameLen));
      entries.push({ name, method: u16(buf, p + 10), compressedSize: u32(buf, p + 20), size: u32(buf, p + 24), offset: u32(buf, p + 42) });
      p += 46 + nameLen + extraLen + commentLen;
    }
    this.entries = entries;
  }

  find(name: string): ZipEntry | undefined {
    return this.entries.find((e) => e.name === name);
  }

  /** Entry bytes; null when too large, zip64, encrypted or an unknown method. */
  read(e: ZipEntry): Uint8Array | null {
    if (e.size > this.maxEntryBytes || e.size === 0xffffffff || e.compressedSize === 0xffffffff) return null;
    if (e.size > this.budget.remaining || this.readOffsets.has(e.offset)) return null;
    this.readOffsets.add(e.offset);
    const b = this.buf;
    if (e.offset + 30 > b.length || u32(b, e.offset) !== 0x04034b50) return null;
    if (u16(b, e.offset + 6) & 1) return null; // encrypted
    const start = e.offset + 30 + u16(b, e.offset + 26) + u16(b, e.offset + 28);
    const data = b.subarray(start, start + e.compressedSize);
    if (e.method === 0) {
      this.budget.remaining -= data.byteLength;
      return data;
    }
    if (e.method !== 8) return null;
    try {
      const out = new Uint8Array(inflateRawSync(data, { maxOutputLength: Math.max(1, Math.min(e.size + 1024, this.budget.remaining)) }));
      this.budget.remaining -= out.byteLength;
      return out;
    } catch {
      return null;
    }
  }

  readText(e: ZipEntry): string | null {
    const b = this.read(e);
    return b ? this.utf8.decode(b) : null;
  }
}
