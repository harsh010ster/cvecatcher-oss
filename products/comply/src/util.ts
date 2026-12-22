import type { Asset, Finding, FindingState } from '@cvecatcher/contracts';
import { sha256Hex } from '@cvecatcher/contracts';

/** Stable product identifier for an asset: purl, else CPE, else an opaque URN over the asset id. */
export function productId(asset: Asset): string {
  return asset.purl ?? asset.cpe ?? `urn:cvecatcher:asset:${asset.id}`;
}

/** Code-unit string compare (locale independent, so output never depends on the host's ICU data). */
export function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function sortedUnique(values: readonly string[]): string[] {
  return [...new Set(values)].sort(cmp);
}

/** Deterministic RFC 4122-shaped UUID (version nibble 5, variant 10xx) derived from a seed. */
export function deterministicUuid(seed: string): string {
  const h = sha256Hex(seed).slice(0, 32).split('');
  h[12] = '5';
  h[16] = ((parseInt(h[16]!, 16) & 0x3) | 0x8).toString(16);
  const s = h.join('');
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20, 32)}`;
}

export const OPEN_STATES: readonly FindingState[] = ['NEW', 'NEEDS_HUMAN', 'AFFECTED', 'FIX_AVAILABLE', 'PR_OPEN', 'AWAITING_REVIEW', 'AUTO_MERGED'];

export function isOpen(f: Finding): boolean {
  return OPEN_STATES.includes(f.state);
}

const HOUR_MS = 3_600_000;

export function hoursBetween(fromIso: string, toIso: string): number {
  return (Date.parse(toIso) - Date.parse(fromIso)) / HOUR_MS;
}

export function addHours(iso: string, hours: number): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) throw new RangeError(`invalid ISO timestamp: ${iso}`);
  return new Date(t + hours * HOUR_MS).toISOString();
}

/** Rounds to 2 decimals so float noise never leaks into serialized output. */
export function round2(n: number): number {
  return Math.round(n * 100) / 100;
}
