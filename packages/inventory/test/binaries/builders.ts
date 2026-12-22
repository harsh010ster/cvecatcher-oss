/** Synthetic binaries for hermetic tests: real container formats, made-up content (no third-party code). */
import { deflateRawSync, deflateSync } from 'node:zlib';

const enc = new TextEncoder();

/** A ZIP archive (deflate) with the given entries. */
export function zip(entries: Record<string, string | Uint8Array>): Uint8Array {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const [name, content] of Object.entries(entries)) {
    const data = Buffer.from(typeof content === 'string' ? enc.encode(content) : content);
    const comp = deflateRawSync(data);
    const n = Buffer.from(name, 'utf8');
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(8, 8);
    lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(n.length, 26);
    locals.push(lh, n, comp);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(8, 10);
    ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(n.length, 28); ch.writeUInt32LE(offset, 42);
    centrals.push(ch, n);
    offset += 30 + n.length + comp.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(Object.keys(entries).length, 8); eocd.writeUInt16LE(Object.keys(entries).length, 10);
  eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...locals, cd, eocd]));
}

/** Minimal little-endian ELF64 with the given sections (plus .shstrtab), and optional extra bytes in the body. */
export function elf64(sections: Record<string, Uint8Array>, body: Uint8Array = new Uint8Array()): Uint8Array {
  const names = ['', ...Object.keys(sections), '.shstrtab'];
  const shstr = Buffer.from(`${names.join('\0')}\0`, 'latin1');
  const nameOff = (i: number) => names.slice(0, i).reduce((n, s) => n + s.length + 1, 0);
  const parts: Buffer[] = [Buffer.alloc(64), Buffer.from(body)];
  let off = 64 + body.length;
  const hdrs: { name: number; offset: number; size: number }[] = [{ name: 0, offset: 0, size: 0 }];
  Object.values(sections).forEach((data, i) => { hdrs.push({ name: nameOff(i + 1), offset: off, size: data.length }); parts.push(Buffer.from(data)); off += data.length; });
  hdrs.push({ name: nameOff(names.length - 1), offset: off, size: shstr.length }); parts.push(shstr); off += shstr.length;
  const shoff = off;
  for (const h of hdrs) {
    const sh = Buffer.alloc(64);
    sh.writeUInt32LE(h.name, 0); sh.writeUInt32LE(1, 4); sh.writeBigUInt64LE(BigInt(h.offset), 0x18); sh.writeBigUInt64LE(BigInt(h.size), 0x20);
    parts.push(sh);
  }
  const out = Buffer.concat(parts);
  out.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  out.writeBigUInt64LE(BigInt(shoff), 0x28); out.writeUInt16LE(64, 0x3a); out.writeUInt16LE(hdrs.length, 0x3c); out.writeUInt16LE(hdrs.length - 1, 0x3e);
  return new Uint8Array(out);
}

const uvarint = (n: number) => { const b: number[] = []; while (n >= 0x80) { b.push((n & 0x7f) | 0x80); n = Math.floor(n / 128); } b.push(n); return Buffer.from(b); };

/** Go >= 1.18 build info blob (inline strings), as `go build` writes it. */
export function goBuildInfo(goVersion: string, modinfoLines: string[]): Uint8Array {
  const hdr = Buffer.alloc(32);
  hdr.write('\xff Go buildinf:', 0, 'latin1'); hdr[14] = 8; hdr[15] = 2;
  const sentinel = Buffer.alloc(16, 0x41);
  const mod = Buffer.concat([sentinel, Buffer.from(`${modinfoLines.join('\n')}\n`, 'latin1'), sentinel]);
  const v = Buffer.from(goVersion, 'latin1');
  return new Uint8Array(Buffer.concat([hdr, uvarint(v.length), v, uvarint(mod.length), mod]));
}

/** cargo-auditable `.dep-v0` payload. */
export function cargoAuditable(packages: unknown[]): Uint8Array {
  return new Uint8Array(deflateSync(Buffer.from(JSON.stringify({ packages }))));
}

/** Minimal PE32+ image: optional CLR directory, a VS_VERSION_INFO block with the given strings. */
export function pe(opts: { clr?: boolean; strings?: Record<string, string>; fileVersion?: [number, number, number, number]; extra?: string }): Uint8Array {
  const head = Buffer.alloc(0x80 + 24 + 240);
  head.write('MZ', 0, 'latin1'); head.writeUInt32LE(0x80, 0x3c);
  head.write('PE\0\0', 0x80, 'latin1'); head.writeUInt16LE(0x8664, 0x84); head.writeUInt16LE(0, 0x86); head.writeUInt16LE(240, 0x80 + 20);
  const opt = 0x80 + 24;
  head.writeUInt16LE(0x20b, opt); head.writeUInt32LE(16, opt + 108);
  if (opt + 112 + 14 * 8 + 8 <= head.length && opts.clr) { head.writeUInt32LE(0x2000, opt + 112 + 14 * 8); head.writeUInt32LE(0x48, opt + 112 + 14 * 8 + 4); }
  const parts: Buffer[] = [head, Buffer.alloc(16), Buffer.from(opts.extra ?? '', 'latin1'), Buffer.alloc(4)];
  parts.push(Buffer.from('VS_VERSION_INFO\0', 'utf16le'), Buffer.alloc(2));
  const fixed = Buffer.alloc(52);
  fixed.writeUInt32LE(0xfeef04bd, 0);
  const [a, b, c, d] = opts.fileVersion ?? [1, 0, 0, 0];
  fixed.writeUInt32LE(((a << 16) | b) >>> 0, 8); fixed.writeUInt32LE(((c << 16) | d) >>> 0, 12);
  parts.push(fixed);
  for (const [k, v] of Object.entries(opts.strings ?? {})) parts.push(Buffer.from(`${k}\0`, 'utf16le'), Buffer.alloc(2), Buffer.from(`${v}\0`, 'utf16le'), Buffer.alloc(2));
  return new Uint8Array(Buffer.concat(parts));
}
