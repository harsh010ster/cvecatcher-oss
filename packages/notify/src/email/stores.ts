/**
 * Persistence the integrator wires (Postgres tables in apps/worker / apps/api). In-memory versions for tests and dev.
 * None of these store an address in clear: deliverability is keyed by `addressHash`, unsubscribes by `recipientKey`.
 */
import { hasEmailOptIn, type EmailConsentStore } from '@cvecatcher/contracts';
import type { UnsubscribeCategory } from './unsubscribe.js';

/** Remembers which idempotency keys were sent, so a retry returns the first messageId instead of sending again. */
export interface EmailIdempotencyStore {
  get(key: string): Promise<{ messageId: string } | null>;
  put(key: string, messageId: string, at: string): Promise<void>;
}

export type UndeliverableReason = 'hard-bounce' | 'complaint' | 'rejected';

/** Addresses we must stop sending to (hard bounces, spam complaints, provider says inactive). */
export interface DeliverabilityStore {
  isUndeliverable(addressHash: string): Promise<boolean>;
  markUndeliverable(addressHash: string, reason: UndeliverableReason, at: string): Promise<void>;
}

/** Per-recipient opt-outs of notification email categories. Account emails ignore this. */
export interface UnsubscribeStore {
  isUnsubscribed(recipientKey: string, category: UnsubscribeCategory): Promise<boolean>;
  unsubscribe(recipientKey: string, category: UnsubscribeCategory, at: string): Promise<void>;
}

export class InMemoryEmailIdempotencyStore implements EmailIdempotencyStore {
  readonly entries = new Map<string, { messageId: string; at: string }>();
  async get(key: string) {
    const e = this.entries.get(key);
    return e ? { messageId: e.messageId } : null;
  }
  async put(key: string, messageId: string, at: string) {
    if (!this.entries.has(key)) this.entries.set(key, { messageId, at });
  }
}

export class InMemoryDeliverabilityStore implements DeliverabilityStore {
  readonly entries = new Map<string, { reason: UndeliverableReason; at: string }>();
  async isUndeliverable(hash: string) { return this.entries.has(hash); }
  async markUndeliverable(hash: string, reason: UndeliverableReason, at: string) {
    if (!this.entries.has(hash)) this.entries.set(hash, { reason, at });
  }
}

export class InMemoryUnsubscribeStore implements UnsubscribeStore {
  readonly entries = new Map<string, string>();
  async isUnsubscribed(key: string, category: UnsubscribeCategory) {
    return this.entries.has(`${key}|${category}`) || this.entries.has(`${key}|all`);
  }
  async unsubscribe(key: string, category: UnsubscribeCategory, at: string) {
    if (!this.entries.has(`${key}|${category}`)) this.entries.set(`${key}|${category}`, at);
  }
}

/**
 * E-mail consent (opt-in, default off). Optional mail (alerts, the weekly summary, fix-released,
 * scan-done mails) goes only to people who opted in; mandatory mail ignores this.
 */
export interface EmailConsent {
  hasOptedIn(userId: string): Promise<boolean>;
}

/** Nobody has opted in: only mandatory e-mail goes out (the default when nothing is wired). */
export const NO_EMAIL_CONSENT: EmailConsent = { hasOptedIn: async () => false };

/** EmailConsent over the people's own answers (packages/accounts PgEmailConsentStore). */
export function emailConsentFrom(store: Pick<EmailConsentStore, 'get'>): EmailConsent {
  return { hasOptedIn: async (userId) => hasEmailOptIn(await store.get(userId)) };
}

/** Test helper: these user ids have opted in. */
export class InMemoryEmailConsent implements EmailConsent {
  readonly optedIn: Set<string>;
  constructor(userIds: Iterable<string> = []) { this.optedIn = new Set(userIds); }
  async hasOptedIn(userId: string) { return this.optedIn.has(userId); }
}
