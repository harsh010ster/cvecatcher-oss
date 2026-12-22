#!/usr/bin/env node
// Verify a cvecatcher deletion receipt with the published Ed25519 public key. No dependencies.
//
//   node tools/trust/verify-receipt.mjs deletion-receipt.json deletion-receipt-key.pem
// Exit 0: valid. Exit 1: invalid (tampered, wrong key). Exit 2: usage or unreadable input.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

/** Same canonical JSON as @cvecatcher/contracts canonicalJson: sorted keys, no whitespace. */
export function canonicalJson(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`;
}

export function keyId(publicKeyPem) {
  return createHash('sha256').update(publicKeyPem.trim()).digest('hex').slice(0, 16);
}

export function verifyReceipt(receipt, publicKeyPem) {
  if (!receipt || receipt.algorithm !== 'Ed25519' || typeof receipt.signature !== 'string' || !receipt.body) return { ok: false, reason: 'not a signed receipt' };
  if (receipt.keyId !== keyId(publicKeyPem)) return { ok: false, reason: 'signed with a different key' };
  try {
    const ok = verify(null, Buffer.from(canonicalJson(receipt.body), 'utf8'), createPublicKey(publicKeyPem), Buffer.from(receipt.signature, 'base64url'));
    return ok ? { ok: true } : { ok: false, reason: 'signature does not match (the receipt was altered)' };
  } catch {
    return { ok: false, reason: 'unreadable key or signature' };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [file, keyFile] = process.argv.slice(2);
  if (!file || !keyFile) {
    console.error('usage: verify-receipt.mjs <receipt.json> <public-key.pem>');
    process.exit(2);
  }
  let receipt, pem;
  try {
    receipt = JSON.parse(readFileSync(file, 'utf8'));
    pem = readFileSync(keyFile, 'utf8');
  } catch (e) {
    console.error(`cannot read input: ${e.message}`);
    process.exit(2);
  }
  const r = verifyReceipt(receipt, pem);
  if (!r.ok) {
    console.error(`INVALID: ${r.reason}`);
    process.exit(1);
  }
  const b = receipt.body;
  const rows = b.deleted.reduce((n, d) => n + d.rows, 0);
  console.log(`VALID receipt ${b.receiptId}: ${b.kind} ${b.subjectId} deleted at ${b.completedAt}; ${rows} rows in ${b.deleted.filter((d) => d.status === 'deleted').length} tables; retained: ${b.retained.map((x) => x.table).join(', ') || 'nothing'}`);
}
