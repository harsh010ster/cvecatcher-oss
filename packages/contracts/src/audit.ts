import type { AuditEvent } from './domain.js';
import { canonicalJson, sha256Hex } from './ids.js';

/** First prevHash of every tenant's audit chain. */
export const GENESIS_HASH = '0'.repeat(64);

/** Hash = sha256(prevHash + canonicalJson(event without hash/prevHash)). Every AuditLog implementation and verifier uses this. */
export function auditHash(prevHash: string, e: Omit<AuditEvent, 'hash' | 'prevHash'>): string {
  return sha256Hex(prevHash + canonicalJson(e));
}
