// @vitest-environment happy-dom
import { describe, expect, it } from 'vitest';
import { ApiError } from '../src/api/types.js';
import { explainCode, explainError, renderError } from '../src/client/errors.js';

/** Every code a route can answer with (connections, repos, triage, auth, workspaces). */
const CODES = [
  'invalid_request', 'unsupported_provider', 'unsupported_auth', 'not_configured', 'invalid_state', 'state_expired', 'host_rejected', 'connection_not_found',
  'connection_exists', 'repo_not_found', 'repo_exists', 'target_not_found', 'invalid_git_url', 'not_a_git_repository', 'private_network_url', 'upload_rejected',
  'provider_error', 'invalid_body', 'invalid_kind', 'invalid_until', 'invalid_justification', 'invalid_reason', 'invalid_assignee', 'invalid_ids', 'bulk_limit',
  'invalid_cursor', 'unknown_team', 'unknown_user', 'not_found', 'forbidden_scope', 'forbidden_team', 'invalid_transition', 'not_suppressed', 'triage_not_configured',
  'internal', 'session_required', 'session_invalid', 'csrf_failed', 'forbidden', 'workspace_mismatch', 'not_member', 'last_owner', 'invite_invalid',
  'invite_email_mismatch', 'invalid_input', 'user_erased', 'owner_required', 'provider_not_configured', 'unknown_provider', 'state_mismatch', 'provider_denied',
  'token_exchange_failed', 'profile_failed', 'email_missing', 'link_invalid', 'limit_reached', 'signup_not_allowed',
];

describe('error explanations', () => {
  it('give every api error code a sentence and a next step, never the server message', () => {
    for (const code of CODES) {
      for (const status of [400, 403, 404, 409, 500]) {
        const x = explainError(new ApiError(status, 'INTERNAL DEVELOPER MESSAGE', code));
        expect(x.message, code).toMatch(/^[A-Z].*\.$/);
        expect(x.next, code).toMatch(/^[A-Z].*\.$/);
        expect(`${x.message} ${x.next}`).not.toContain('INTERNAL DEVELOPER MESSAGE');
      }
    }
    for (const status of [0, 401, 403, 404, 409, 413, 429, 500, 502, 503, 418]) {
      const x = explainError(new ApiError(status, 'dev text'));
      expect(x.message).toMatch(/\.$/);
      expect(x.next).toMatch(/\.$/);
    }
    expect(explainError(new Error('boom')).next).toMatch(/Reload/);
  });

  it('limits name the number and who can raise it', () => {
    const x = explainError(new ApiError(409, 'x', 'limit_reached', { resource: 'privateRepos', limit: 1 }));
    expect(x.message).toBe('This installation allows 1 private repository per workspace, and this would go over it.');
    expect(x.next).toContain('ask whoever runs this installation');
    expect(x.action).toBeUndefined();
    expect(explainError(new ApiError(409, 'x', 'limit_reached', { resource: 'members', limit: 3 })).message).toContain('3 members');
  });

  it('sign-in error codes and unknown ones read plainly', () => {
    expect(explainCode('link_invalid').next).toBe('Request a new link below.');
    expect(explainCode('<script>').message).toBe('Something went wrong while signing you in.');
  });

  it('renders an alert with the next step and the action link', () => {
    const el = renderError(new ApiError(401, 'x', 'session_required'), 'Could not add');
    expect(el.getAttribute('role')).toBe('alert');
    expect(el.textContent).toContain('Could not add');
    expect(el.querySelector('a')!.getAttribute('href')).toBe('/sign-in');
    expect(renderError(new ApiError(400, 'x', 'upload_rejected', { path: 'yarn.lock' })).textContent).toContain('We could not read yarn.lock');
  });
});
