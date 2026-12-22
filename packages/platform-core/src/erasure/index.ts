// Self-service deletion, deletion receipts and ledger, proof of access, data export (see ./README.md).
export {
  WORKSPACE_ERASURE_PLAN, retainedTables, unclassifiedOwnedTables, wherePredicate, quoteTable, splitTable,
  type TableAction, type TableErasure,
} from './plan.js';
export {
  ErasureEngine, ErasureVerificationError, tableExists,
  type AccountErasureDeps, type AccountErasureInput, type ErasureEngineOptions, type KeyCache, type TenantKeyDestroyer,
  type WorkflowEraser, type WorkspaceErasureResult,
} from './engine.js';
export { FileDeletionLedger, PgDeletionLedger, SubjectHasher, TeeDeletionLedger, type DeletionLedger, type LedgerEntry, type SubjectKind } from './ledger.js';
export {
  Ed25519ReceiptSigner, PgReceiptStore, RECEIPT_STATEMENTS, RECEIPT_TTL_DAYS, RECEIPT_VERSION, receiptKeyId, verifyReceipt,
  type DeletionReceiptBody, type ReceiptExternalLine, type ReceiptRetainedLine, type ReceiptSigner, type ReceiptTableLine,
  type SignedReceipt, type StoredReceipt,
} from './receipt.js';
export { ErasureConflictError, PgErasureRequestStore, type ErasureRequest, type ErasureStatus } from './requests.js';
export { DataRightsService, DEFAULT_UNDO_WINDOW_DAYS, type DataRightsServiceOptions, type ErasureNotifier, type RunOutcome } from './service.js';
export {
  ACCESS_POLICY, ACCESS_PURPOSES, AccessDeniedError, AccessLoggingGitHostClient, MemoryAccessLog, PgAccessLog, classifyPath, isAllowed,
  type AccessLog, type AccessLogEntry, type AccessLogPage, type AccessLoggingOptions, type AccessOutcome, type AccessPurpose, type FileClass,
} from './access-log.js';
export {
  DEFAULT_DISCONNECT_RETENTION_DAYS, DEFAULT_DISCONNECT_WARNING_DAYS, PgDisconnectedSources, TARGET_SCOPED_TABLES, type DisconnectedSource,
} from './disconnects.js';
