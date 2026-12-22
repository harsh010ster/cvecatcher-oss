/**
 * The worker side of self-service deletion in the hosted product. The API takes the requests (undo window);
 * this hourly sweep (erasureSweepWorkflow, schedule vc-erasure-sweep) runs those whose window has closed and the
 * disconnected-source retention.
 *
 * Shared with the API, read here only (the API creates them on its first start, like the telemetry pepper):
 *   VC_ERASURE_PEPPER        or the platform secret `erasure.pepper`               (subject hashes)
 *   VC_RECEIPT_SIGNING_KEY   or the platform secret `erasure.receipt-signing-key`  (Ed25519, signs receipts)
 * Worker only:
 *   VC_ERASURE_LEDGER_PATH       a file copy of the ledger on a volume outside the database backups (restore step).
 *
 * Until the shared secrets exist the sweep runs nothing and logs why (never a value). A run that fails is retried by
 * the next sweep (DataRightsService marks it failed).
 */
import type { Clock, Logger, Mailer, PersonalRefStore, SecretStore, TenantId } from '@cvecatcher/contracts';
import {
  DataRightsService, Ed25519ReceiptSigner, ErasureEngine, FileDeletionLedger, PgDeletionLedger, PgDisconnectedSources, PgErasureRequestStore,
  PgReceiptStore, SubjectHasher, TeeDeletionLedger, type AccountErasureDeps, type Db, type KeyCache, type WorkflowEraser,
} from '@cvecatcher/platform-core';
import { createErasureActivities, type DeletionRunner, type ErasureActivitiesDeps } from './activities.js';
import type { ErasureActivities } from './constants.js';
import { MailerErasureNotifier } from './notifier.js';

export const ERASURE_PEPPER_ENV = 'VC_ERASURE_PEPPER';
export const ERASURE_PEPPER_SECRET = 'erasure.pepper';
export const RECEIPT_KEY_ENV = 'VC_RECEIPT_SIGNING_KEY';
export const RECEIPT_KEY_SECRET = 'erasure.receipt-signing-key';
/** apps/api main.ts PERSONAL_REF_PEPPER_SECRET (hosted: in the platform tenant). */
export const PERSONAL_REF_PEPPER_SECRET = 'governance.personal_ref_pepper';
const PLATFORM: TenantId = 'platform';

export interface WorkerErasureOptions {
  db: Db;
  env: Record<string, string | undefined>;
  secrets: Pick<SecretStore, 'get'>;
  logger: Logger;
  clock: Clock;
  /** The person's address before erasure, and the account erasure itself (PgAccountsStore). */
  accounts: { getUser(userId: string): Promise<{ email: string } | null>; eraseUser(userId: string): Promise<void> };
  /** Workspace owners (source-data warnings). */
  owners(tenantId: TenantId): Promise<string[]>;
  ledgerPath?: string;
  /** Temporal schedules and workflows of a deleted workspace (TemporalWorkflowEraser over the bound client). */
  workflows?: WorkflowEraser;
  keyCaches?: readonly KeyCache[];
  /** Pseudonymous refs of the person in each workspace (built from the platform pepper when absent and readable). */
  personalRefs?: () => Promise<PersonalRefStore | null>;
  /** Product events and feedback of the person (telemetry actor hash), when the pepper exists. */
  actorHash?: () => Promise<((userId: string) => string) | null>;
  mail?: { mailer: Pick<Mailer, 'send'>; appBaseUrl: string; apiBaseUrl: string };
  targets: ErasureActivitiesDeps['targets'];
  region: 'eu' | 'us';
}

export interface WorkerErasure {
  activities: ErasureActivities & ReturnType<typeof createErasureActivities>;
  /** Startup warnings (missing configuration; names only). */
  warnings: string[];
  /** The service the sweep runs (null until the shared secrets exist). Exposed for tests and the restore runbook. */
  service(): Promise<DataRightsService | null>;
}

async function shared(o: WorkerErasureOptions, env: string, name: string): Promise<string | null> {
  const fromEnv = o.env[env]?.trim();
  if (fromEnv) return fromEnv;
  try {
    return await o.secrets.get(PLATFORM, name);
  } catch (e) {
    o.logger.warn('erasure secret unreadable', { secret: name, error: e instanceof Error ? e.name : 'unknown' });
    return null;
  }
}

export function createWorkerErasure(o: WorkerErasureOptions): WorkerErasure {
  const logger = o.logger.child({ component: 'erasure' });
  const warnings: string[] = [];
  if (!o.ledgerPath) warnings.push('erasure: VC_ERASURE_LEDGER_PATH is not set: the deletion ledger is kept in the database only (a restored backup could not be re-erased from a file copy)');

  const engine = new ErasureEngine({
    db: o.db, logger, clock: o.clock,
    ...(o.workflows ? { workflows: o.workflows } : {}),
    ...(o.keyCaches ? { keyCaches: o.keyCaches } : {}),
  });
  const ledger = o.ledgerPath ? new TeeDeletionLedger([new PgDeletionLedger(o.db), new FileDeletionLedger(o.ledgerPath)]) : new PgDeletionLedger(o.db);
  const notifier = o.mail ? new MailerErasureNotifier({ mailer: o.mail.mailer, apiBaseUrl: o.mail.apiBaseUrl, appBaseUrl: o.mail.appBaseUrl, owners: o.owners }) : undefined;

  let cached: DataRightsService | null = null;
  const service = async (): Promise<DataRightsService | null> => {
    if (cached) return cached;
    const pepper = await shared(o, ERASURE_PEPPER_ENV, ERASURE_PEPPER_SECRET);
    const key = await shared(o, RECEIPT_KEY_ENV, RECEIPT_KEY_SECRET);
    if (!pepper || !key) {
      logger.warn('erasure sweep idle: the API creates the erasure pepper and receipt key on its first start', { pepper: !!pepper, receiptKey: !!key });
      return null;
    }
    const accountDeps: Omit<AccountErasureDeps, 'accounts'> = {};
    const refs = o.personalRefs ? await o.personalRefs() : null;
    if (refs) accountDeps.personalRefs = refs;
    const actor = o.actorHash ? await o.actorHash() : null;
    if (actor) accountDeps.actorHash = actor;
    cached = new DataRightsService({
      db: o.db, engine, requests: new PgErasureRequestStore(o.db), receipts: new PgReceiptStore(o.db),
      signer: new Ed25519ReceiptSigner(key.replace(/\\n/g, '\n')), ledger, hasher: new SubjectHasher(pepper), logger, clock: o.clock,
      accounts: o.accounts, accountDeps, ...(notifier ? { notifier } : {}),
    });
    return cached;
  };
  const deletions: DeletionRunner = {
    async runDue(limit) {
      const s = await service();
      return s ? s.runDue(limit) : [];
    },
  };
  const activities = createErasureActivities({
    deletions, sources: new PgDisconnectedSources(o.db), targets: o.targets, logger, clock: o.clock, region: o.region,
    ...(notifier ? { notifier } : {}),
  });
  return { activities, warnings, service };
}
