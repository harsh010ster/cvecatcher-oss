/**
 * Every API error becomes one plain sentence and a next step (and, where one helps, a link that takes it).
 * Codes are the stable `details.code` values of the Wave 13 routes (auth, workspaces, connections, repos, limits,
 * triage). Server messages are never shown as-is: they are written for developers.
 */
import { ApiError } from '../api/types.js';
import { h } from './dom.js';

export interface Explained {
  message: string;
  next: string;
  action?: { label: string; href: string };
}

const RESOURCE: Record<string, [string, string]> = {
  privateRepos: ['private repository', 'private repositories'],
  publicRepos: ['public repository', 'public repositories'],
  members: ['member', 'members'],
};

/** The installation's own limits (VC_LIMITS): how many, and what to do about it. */
function limitReached(e: ApiError): Explained {
  const limit = typeof e.details['limit'] === 'number' ? e.details['limit'] : undefined;
  const res = RESOURCE[String(e.details['resource'])];
  const message = res && limit !== undefined
    ? `This installation allows ${limit} ${limit === 1 ? res[0] : res[1]} per workspace, and this would go over it.`
    : 'This goes over what this installation allows per workspace.';
  return { message, next: 'Remove something you no longer need, or ask whoever runs this installation to raise the limit.' };
}

/** Sentence + next step for a code (API error codes and the sign-in page's ?error= codes). */
const BY_CODE: Record<string, Explained> = {
  network: { message: 'We could not reach cvecatcher.', next: 'Check your internet connection, then try again.' },
  bad_response: { message: 'We received an answer we did not understand.', next: 'Reload the page. If it keeps happening, tell whoever runs this installation.' },
  session_required: { message: 'You are signed out.', next: 'Sign in to continue.', action: { label: 'Sign in', href: '/sign-in' } },
  session_invalid: { message: 'Your session has ended.', next: 'Sign in again to continue.', action: { label: 'Sign in', href: '/sign-in' } },
  csrf_failed: { message: 'This page is out of date with your session.', next: 'Reload the page and try again.' },
  forbidden: { message: 'Your role in this workspace does not allow this.', next: 'Ask a workspace owner or admin to do it, or to change your role.' },
  owner_required: { message: 'Only the workspace owner can do this.', next: 'Ask the owner to do it, or to make you an owner on the Members page.' },
  workspace_mismatch: { message: 'This belongs to another workspace.', next: 'Switch to that workspace with the switcher at the top, then try again.' },
  not_member: { message: 'That person is no longer a member of this workspace.', next: 'Reload the page to see the current members.' },
  last_owner: { message: 'A workspace needs at least one owner.', next: 'Make someone else an owner first.' },
  invite_invalid: { message: 'This invite is no longer valid: it expired, was used, or was withdrawn.', next: 'Ask the person who invited you to send a new one.' },
  already_member: { message: 'You are already a member of this workspace, so this invite was not used.', next: 'The invite is for someone else: send them the link, or open it in a private window and sign in as the invited person.' },
  invite_email_mismatch: { message: 'This invite was sent to a different email address.', next: 'Sign in with the address the invite was sent to, or ask for a new invite.' },
  invalid_input: { message: 'Some of what you entered is not valid.', next: 'Check the highlighted fields and try again.' },
  user_erased: { message: 'This account was deleted.', next: 'Sign up again with a new account.' },
  // sign-in (?error= on /sign-in)
  unknown_provider: { message: 'That sign-in method is not available.', next: 'Pick another way to sign in below.' },
  provider_not_configured: { message: 'That sign-in method is not turned on for this server.', next: 'Pick another way to sign in below.' },
  state_mismatch: { message: 'The sign-in was started in another tab or browser.', next: 'Start again from this page.' },
  state_expired: { message: 'The sign-in took too long and expired.', next: 'Start again from this page.' },
  provider_denied: { message: 'The sign-in was cancelled at the provider.', next: 'Try again, and approve access when the provider asks.' },
  token_exchange_failed: { message: 'We could not confirm your account with the provider.', next: 'Try again in a minute, or use another sign-in method.' },
  profile_failed: { message: 'We could not read your profile from the provider.', next: 'Try again in a minute, or use another sign-in method.' },
  email_missing: { message: 'Your account at the provider has no verified email address.', next: 'Verify an email there, or use the email sign-in link below.' },
  signup_not_allowed: { message: 'This installation does not accept new accounts for this address.', next: 'Ask whoever runs it for an invitation, or sign in with an address it accepts.' },
  link_invalid: { message: 'This sign-in link has expired or was already used.', next: 'Request a new link below.' },
  unavailable: { message: 'Sign-in is not available right now.', next: 'Try again in a minute.' },
  rate_limited: { message: 'Too many attempts in a short time.', next: 'Wait a minute, then try again.' },
  // connections and repos
  invalid_request: { message: 'Some of what you entered is not valid.', next: 'Check the form and try again.' },
  unsupported_provider: { message: 'We cannot connect to that kind of Git host.', next: 'Pick one of the hosts listed, or add the repository by its Git URL.' },
  unsupported_auth: { message: 'That host cannot be connected this way.', next: 'Use the other option offered for this host (an access token for self-managed servers).' },
  not_configured: { message: 'This is not set up on this cvecatcher server yet.', next: 'Ask your cvecatcher administrator, or use another way to add your code.' },
  invalid_state: { message: 'This connection attempt was started by someone else or in another workspace.', next: 'Start connecting again from this workspace.', action: { label: 'Connect again', href: '/repos/add' } },
  host_rejected: { message: 'The Git host did not confirm the connection.', next: 'Start again from the add repositories page.', action: { label: 'Connect again', href: '/repos/add' } },
  connection_not_found: { message: 'That connection no longer exists.', next: 'Reload the page; connect the host again if you still need it.' },
  connection_exists: { message: 'This account is already connected.', next: 'Pick its repositories instead.', action: { label: 'Choose repositories', href: '/repos/add' } },
  repo_not_found: { message: 'The connection cannot see that repository.', next: 'Give the connection access to it on the Git host, then reload this list.' },
  repo_exists: { message: 'This repository is already added.', next: 'Find it on the Repositories page.', action: { label: 'Open Repositories', href: '/repos' } },
  target_not_found: { message: 'That repository is no longer in this workspace.', next: 'Reload the page.' },
  invalid_git_url: { message: 'That does not look like a Git URL.', next: 'Use https://host/owner/repo.git or git@host:owner/repo.git.' },
  not_a_git_repository: { message: 'We found no Git repository at that address.', next: 'Check the URL, and that the repository is public or has our deploy key.' },
  private_network_url: { message: 'That address is on a private network, which this installation does not allow.', next: 'Ask whoever runs this installation to set VC_ALLOW_PRIVATE_GIT_HOSTS=true.' },
  upload_rejected: { message: 'We could not read that file as a lockfile or SBOM.', next: 'Upload a lockfile such as package-lock.json, yarn.lock, poetry.lock, go.sum or Gemfile.lock, or a CycloneDX or SPDX SBOM.' },
  provider_error: { message: 'The Git host did not answer.', next: 'Wait a minute and try again.' },
  // triage
  invalid_reason: { message: 'A short reason is needed.', next: 'Say in a few words why, so your team and auditors understand it later.' },
  invalid_until: { message: 'That date does not work.', next: 'Pick a date in the future.' },
  invalid_justification: { message: 'Pick why the finding does not affect you.', next: 'Choose one of the listed reasons (they are the standard VEX justifications).' },
  invalid_assignee: { message: 'That team cannot be assigned.', next: 'Pick another team.' },
  unknown_team: { message: 'That team no longer exists.', next: 'Reload the page and pick another team.' },
  // People and teams
  unknown_user: { message: 'That person is not a member of this workspace.', next: 'Reload the page and pick someone from the list.' },
  invalid_member: { message: 'That person cannot be added.', next: 'Pick someone from the list of members.' },
  default_team: { message: 'This is the default team: findings no ownership rule matches go to it, so it cannot be deleted.', next: 'Rename it instead, or make another team the default in ownership.yaml.' },
  team_members_not_configured: { message: 'Team membership is not available on this server.', next: 'Ask your cvecatcher administrator.' },
  bulk_limit: { message: 'You can act on up to 500 findings at a time.', next: 'Select fewer findings and repeat for the rest.' },
  invalid_ids: { message: 'No findings were selected.', next: 'Select at least one finding.' },
  forbidden_team: { message: 'You can hand a finding only to a team you are in.', next: 'Pick one of your teams, or ask a workspace admin.' },
  forbidden_scope: { message: 'This finding is outside the teams you can see.', next: 'Ask a workspace admin for access.' },
  invalid_transition: { message: 'This finding changed in the meantime.', next: 'Reload to see its current state, then try again.' },
  not_suppressed: { message: 'This finding is not snoozed, accepted or marked not affected.', next: 'Reload to see its current state.' },
  triage_not_configured: { message: 'Triage actions are not set up on this server yet.', next: 'Ask your cvecatcher administrator.' },
  not_found: { message: 'We could not find this.', next: 'It may have been removed. Go back and reload.' },
  invalid_body: { message: 'Some of what you entered is not valid.', next: 'Check the form and try again.' },
  // A capability switched off by a feature flag
  feature_disabled: { message: 'This is not available in your workspace.', next: 'Use one of the options shown on this page.' },
  // WP-141 retry now
  scan_running: { message: 'This repository is being scanned right now.', next: 'Wait for this scan to finish; its progress shows on this page.' },
  retry_too_soon: { message: 'This scan was started a moment ago.', next: 'Try again in a few seconds: the button turns back on by itself.' },
  app_not_read_only: { message: 'This GitHub App asks for more than read access, so it was not connected.', next: 'Give the App read-only permissions on GitHub, then connect again. To let cvecatcher open pull requests, whoever runs this installation sets VC_GITHUB_APP_READ_ONLY=off.' },
  unknown_flag: { message: 'That feature flag does not exist.', next: 'Reload the page to see the current flags.' },
};

/**
 * WP-140 (live bug): why GitHub did not confirm a connection (`details.reason` from apps/api connections.ts). The old
 * single "admin rights" hint was wrong for a person who owns the installation.
 */
const AGAIN = { label: 'Back to adding repositories', href: '/repos/add' };
export const HOST_REJECTED: Readonly<Record<string, Explained>> = {
  host_error: { message: 'GitHub stopped the connection before it finished, for example because it was cancelled.', next: 'Start again and choose "Install" or "Save" on GitHub\'s page.', action: AGAIN },
  no_code: { message: 'GitHub did not send the confirmation we need for this installation.', next: 'Start again from the add repositories page; GitHub then asks you to confirm once.', action: AGAIN },
  not_confirmed: { message: 'The GitHub account you are signed in with cannot see this installation.', next: 'Sign in with the GitHub account that installed the app, or ask an owner of the organisation to add you.', action: AGAIN },
  exchange_failed: { message: 'We could not confirm the connection with GitHub just now.', next: 'Try again in a minute. If it keeps happening, tell us with "Suggest a feature or report a problem".', action: AGAIN },
  no_user: { message: 'The Git host did not tell us who you are.', next: 'Start again and approve access on the host\'s page.', action: AGAIN },
  no_installation: { message: 'Our GitHub App is not installed on an account you can access yet.', next: 'Start again and choose where to install it on GitHub\'s page.', action: AGAIN },
};

/** The person's GitHub App installation is linked to another of their workspaces. */
export const OTHER_WORKSPACE: Explained = {
  message: 'Your GitHub App installation is already connected to another cvecatcher workspace. One installation can belong to one workspace.',
  next: 'Switch to that workspace to add its repositories, or install the App on another GitHub account or organisation for this one.',
  action: AGAIN,
};

/** The sign-in page's `?error=` code (from the api's redirect). */
export function explainCode(code: string): Explained {
  return BY_CODE[code] ?? { message: 'Something went wrong while signing you in.', next: 'Try again, or use another sign-in method.' };
}

export function explainError(e: unknown): Explained {
  if (!(e instanceof ApiError)) return { message: 'Something went wrong in this page.', next: 'Reload the page and try again.' };
  if (e.code === 'limit_reached') return limitReached(e);
  if (e.code === 'host_rejected' && typeof e.details['reason'] === 'string' && HOST_REJECTED[e.details['reason']]) return HOST_REJECTED[e.details['reason']]!;
  if (e.code === 'connection_exists' && e.details['reason'] === 'other_workspace') return OTHER_WORKSPACE;
  if (e.code === 'upload_rejected' && typeof e.details['path'] === 'string') {
    return { ...BY_CODE['upload_rejected']!, message: `We could not read ${e.details['path']} as a lockfile or SBOM.` };
  }
  if (e.code && BY_CODE[e.code]) return BY_CODE[e.code]!;
  if (e.status === 0) return BY_CODE['network']!;
  if (e.status === 401) return BY_CODE['session_invalid']!;
  if (e.status === 403) return BY_CODE['forbidden']!;
  if (e.status === 404) return BY_CODE['not_found']!;
  if (e.status === 409) return { message: 'This changed in the meantime.', next: 'Reload the page to see the current state, then try again.' };
  if (e.status === 413) return { message: 'That is too large to upload.', next: 'Upload only the lockfile or SBOM, not the whole project.' };
  if (e.status === 429) return BY_CODE['rate_limited']!;
  if (e.status === 503) return BY_CODE['not_configured']!;
  if (e.status >= 500) return { message: 'Something went wrong on our side.', next: 'Try again in a minute. If it keeps happening, tell whoever runs this installation.' };
  return { message: `That did not work (error ${e.status}).`, next: 'Check what you entered and try again.' };
}

/** An alert box: the sentence, the next step, and the action link when there is one. */
export function renderError(e: unknown, title?: string): HTMLElement {
  return renderExplained(explainError(e), title);
}

export function renderExplained(x: Explained, title?: string): HTMLElement {
  return h(
    'div',
    { class: 'alert error', role: 'alert' },
    title ? h('p', { class: 'alert-title' }, title) : null,
    h('p', null, x.message),
    h('p', { class: 'alert-next' }, x.next, x.action ? [' ', h('a', { href: x.action.href }, x.action.label)] : null),
  );
}
