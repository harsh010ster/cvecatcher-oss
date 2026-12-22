/**
 * Errors with stable codes. The API maps `code` to an HTTP status and returns it verbatim, so the web UI can switch
 * on it. Messages never contain personal data, tokens or provider responses.
 */
export type AccountsErrorCode =
  | 'invalid_input'
  | 'not_found'
  | 'not_member'
  | 'last_owner'
  | 'invite_invalid'
  | 'invite_email_mismatch'
  | 'signup_not_allowed'
  | 'user_erased';

export class AccountsError extends Error {
  constructor(readonly code: AccountsErrorCode, message: string) {
    super(message);
    this.name = 'AccountsError';
  }
}

export type LoginErrorCode =
  | 'unknown_provider'
  | 'provider_not_configured'
  | 'state_mismatch'
  | 'state_expired'
  | 'provider_denied'
  | 'token_exchange_failed'
  | 'profile_failed'
  | 'email_missing'
  | 'link_invalid';

export class LoginError extends Error {
  constructor(readonly code: LoginErrorCode, message: string) {
    super(message);
    this.name = 'LoginError';
  }
}

export function toIso(v: unknown): string {
  if (v instanceof Date) return v.toISOString();
  if (typeof v === 'string') return new Date(v).toISOString();
  throw new TypeError(`expected a timestamp, got ${typeof v}`);
}

export function requireIso(v: string, field: string): string {
  const d = new Date(v);
  if (typeof v !== 'string' || Number.isNaN(d.getTime())) throw new AccountsError('invalid_input', `${field} must be an ISO-8601 timestamp`);
  return d.toISOString();
}
