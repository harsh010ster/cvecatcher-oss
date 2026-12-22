/**
 * Rollout jobs for the platform-core tables with encrypted columns (findings.body,
 * finding_suppressions.reason, scan_reports.body). Inventory has the same for its tables (backfillInventoryFields).
 *
 * Run after migrate() for every workspace (e.g. the worker's start-up or maintenance job):
 *   const cipher = FieldCipher.of(kms);
 *   for (const t of tenantIds) await backfillPlatformCoreFields(db, cipher, t, { logger });
 * and after kms.rotate(t): await reencryptPlatformCoreFields(db, cipher, t).
 */
import type { TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/db.js';
import type { FieldCipher } from '../kms/field-cipher.js';
import {
  backfillFieldEncryption, plaintextRemaining, reencryptFields, type FieldEncryptionTable, type FieldJobOptions, type FieldJobResult,
} from '../kms/field-backfill.js';
import { SUPPRESSIONS_FIELD_ENCRYPTION } from '../triage/store.js';
import { FINDINGS_FIELD_ENCRYPTION } from './findings.js';
import { SCAN_REPORTS_FIELD_ENCRYPTION } from './scan-reports.js';

export const PLATFORM_CORE_FIELD_TABLES: readonly FieldEncryptionTable[] = [FINDINGS_FIELD_ENCRYPTION, SUPPRESSIONS_FIELD_ENCRYPTION, SCAN_REPORTS_FIELD_ENCRYPTION];

export function backfillPlatformCoreFields(db: Db, cipher: FieldCipher, tenantId: TenantId, opts?: FieldJobOptions): Promise<FieldJobResult[]> {
  return backfillFieldEncryption(db, cipher, tenantId, PLATFORM_CORE_FIELD_TABLES, opts);
}

export function reencryptPlatformCoreFields(db: Db, cipher: FieldCipher, tenantId: TenantId, opts?: FieldJobOptions): Promise<FieldJobResult[]> {
  return reencryptFields(db, cipher, tenantId, PLATFORM_CORE_FIELD_TABLES, opts);
}

/** Plaintext rows left per table (the drop migration's gate). */
export function platformCorePlaintextRemaining(db: Db, tenantId: TenantId): Promise<Record<string, number>> {
  return plaintextRemaining(db, tenantId, PLATFORM_CORE_FIELD_TABLES);
}
