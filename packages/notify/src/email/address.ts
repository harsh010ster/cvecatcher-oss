/**
 * Address handling. Addresses exist only inside the Mailer: everything stored or logged uses `addressHash`.
 */
import { sha256Hex, type AccountsStore } from '@cvecatcher/contracts';
import { EmailRecipientError } from './errors.js';

/** Lower-cased, trimmed. (Local parts are case-sensitive in theory; no real provider treats them so.) */
export function normalizeAddress(address: string): string {
  return address.trim().toLowerCase();
}

/** Stable pseudonymous key for an address (sha256 hex of the normalised address). */
export function addressHash(address: string): string {
  return sha256Hex(normalizeAddress(address));
}

// Deliberately strict: one @, no whitespace, no control characters, no angle brackets, quotes, commas or semicolons.
// This also rules out header injection (CR/LF) wherever an address ends up in a header or an SMTP command.
const ADDRESS_RE = /^[^\s@<>()",;:\\[\]\x00-\x1f\x7f]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;

export function isValidAddress(address: string): boolean {
  return address.length <= 254 && ADDRESS_RE.test(address);
}

/** Turns `EmailMessage.to` into an address. */
export interface RecipientResolver {
  /** The user's address, or null when the user does not exist (or was erased). */
  addressOf(userId: string): Promise<string | null>;
}

/** RecipientResolver over the accounts store. Erased users have an anonymised row; their address is not valid. */
export function accountsRecipientResolver(accounts: Pick<AccountsStore, 'getUser'>): RecipientResolver {
  return {
    async addressOf(userId) {
      const user = await accounts.getUser(userId);
      return user && isValidAddress(user.email) ? user.email : null;
    },
  };
}

/** Stable key for a recipient, used for unsubscribe state: `user:<id>` or `addr:<hash>`. */
export function recipientKey(to: { userId: string } | { email: string }): string {
  return 'userId' in to ? `user:${to.userId}` : `addr:${addressHash(to.email)}`;
}

export async function resolveAddress(resolver: RecipientResolver, to: { userId: string } | { email: string }): Promise<string> {
  const address = 'userId' in to ? await resolver.addressOf(to.userId) : to.email.trim();
  if (address === null) throw new EmailRecipientError('user not found or has no address');
  if (!isValidAddress(address)) throw new EmailRecipientError('address is not valid');
  return address;
}
