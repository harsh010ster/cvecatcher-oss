/**
 * Deterministic id builders. Pure and workflow-safe (no Node crypto): uses a
 * small sync SHA-256 so ids can be computed inside Temporal workflow code.
 */
import type { Finding, TenantId } from './domain.js';

export function findingId(tenantId: TenantId, advisoryId: string, assetId: string, teamId: string): string {
  return `finding:${tenantId}|${advisoryId}|${assetId}|${teamId}`;
}

export function assetId(tenantId: TenantId, targetId: string, manifestPath: string | undefined, purlOrCpe: string): string {
  return sha256Hex(`${tenantId}|${targetId}|${manifestPath ?? ''}|${purlOrCpe}`);
}

/**
 * What one row of the Findings list stands for, and what a triage decision applies to: the same
 * advisory in the same package VERSION of the same repository, across all its manifests and files. Finding identity
 * (findingId / assetId) still includes the manifest path; this key groups those findings. A decision made on
 * yaml@1.0 does not cover yaml@2.0.
 */
export interface FindingGroupParts { advisoryId: string; packageKey: string; version: string; targetId: string }

export function findingGroupParts(f: Pick<Finding, 'advisoryId' | 'asset'>): FindingGroupParts {
  return { advisoryId: f.advisoryId, packageKey: `${f.asset.ecosystem ?? f.asset.kind}:${f.asset.name}`, version: f.asset.version, targetId: f.asset.location.targetId };
}

export function findingGroupKey(f: Pick<Finding, 'advisoryId' | 'asset'>): string {
  const p = findingGroupParts(f);
  return `${p.advisoryId}\u0000${p.packageKey}\u0000${p.version}\u0000${p.targetId}`;
}

/** Workflow ids (Temporal). One namespace per tenant, so ids need not include the tenant, but they do for log clarity. */
export const workflowIds = {
  inventory: (tenantId: TenantId) => `inventory:${tenantId}`,
  detect: (tenantId: TenantId) => `detect:${tenantId}`,
  lifecycle: (fid: string) => `lifecycle:${fid}`,
  triage: (fid: string) => `triage:${fid}`,
  fixWatch: (fid: string) => `fixwatch:${fid}`,
  /** contracts v0.7: the tenant's package-watch daemon. */
  packageWatch: (tenantId: TenantId) => `packagewatch:${tenantId}`,
  remediation: (fid: string) => `remediation:${fid}`,
  advisorySync: (source: string) => `advisory-sync:${source}`,
} as const;

/** Cache key for AI / analyzer verdicts. */
export function verdictCacheKey(parts: {
  advisoryId: string;
  purlOrCpe: string;
  codeHash: string;
  promptVersion: string;
  modelId: string;
}): string {
  return sha256Hex(
    [parts.advisoryId, parts.purlOrCpe, parts.codeHash, parts.promptVersion, parts.modelId].join('\u0000'),
  );
}

/** Keyset cursor over advisories ordered by (modified, id). */
export function encodeAdvisoryCursor(modified: string, id: string): string {
  return `${modified}|${id}`;
}
export function decodeAdvisoryCursor(cursor: string): { modified: string; id: string | null } {
  const i = cursor.indexOf('|');
  return i < 0 ? { modified: cursor, id: null } : { modified: cursor.slice(0, i), id: cursor.slice(i + 1) };
}

/** Canonical advisory id preference: CVE > GHSA > anything else; ties by string order. */
export function canonicalAdvisoryId(ids: Iterable<string>): string {
  const rank = (id: string) => (id.startsWith('CVE-') ? 0 : id.startsWith('GHSA-') ? 1 : 2);
  const sorted = [...ids].sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : a > b ? 1 : 0));
  if (!sorted.length) throw new Error('canonicalAdvisoryId: no ids');
  return sorted[0]!;
}

/** Canonical JSON (sorted keys) for hashing inputs deterministically. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

// ---- minimal synchronous SHA-256 (FIPS 180-4), UTF-8 input, hex output ----
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
  0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
  0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
  0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
  0xc67178f2,
]);

export function sha256Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
  view.setUint32(padded.length - 4, bitLen >>> 0);
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15]!, b = w[i - 2]!;
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = [h[0]!, h[1]!, h[2]!, h[3]!, h[4]!, h[5]!, h[6]!, h[7]!];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0]! + a) >>> 0; h[1] = (h[1]! + b) >>> 0; h[2] = (h[2]! + c) >>> 0; h[3] = (h[3]! + d) >>> 0;
    h[4] = (h[4]! + e) >>> 0; h[5] = (h[5]! + f) >>> 0; h[6] = (h[6]! + g) >>> 0; h[7] = (h[7]! + hh) >>> 0;
  }
  return Array.from(h, (x) => x.toString(16).padStart(8, '0')).join('');
}
