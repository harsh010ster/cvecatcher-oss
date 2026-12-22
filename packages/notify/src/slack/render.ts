/**
 * Pure Slack Block Kit renderer for finding notifications.
 *
 * - Deterministic: identical input gives byte-identical output (no clock, no randomness, fixed ordering).
 * - No personal data: only advisory, package, target, team and finding ids are rendered. The CODEOWNERS
 *   rule (`owner.matchedRule`) and `assigneeRef` are deliberately NOT rendered because they can carry
 *   individual handles / pseudonymous person ids.
 * - All interpolated strings are escaped for Slack mrkdwn so data (e.g. a target ref) can never inject
 *   `<!channel>` mentions or links.
 */
import type { FindingState, NotificationAction, NotificationEvent, NotificationKind, PriorityTier, Team } from '@cvecatcher/contracts';

/** action_id values the webhook bridge routes to workflow signals. The button value is always the finding id. */
export const SLACK_ACTION_IDS: Readonly<Record<NotificationAction, string>> = {
  not_affected: 'vc_not_affected',
  take_it: 'vc_take_it',
};

/** block_id of the actions block (stable so the webhook bridge can rely on it). */
export const SLACK_ACTIONS_BLOCK_ID = 'vc_actions';

// ---------------------------------------------------------------- Block Kit subset we emit
export interface SlackText {
  type: 'plain_text' | 'mrkdwn';
  text: string;
  emoji?: boolean;
}
export interface SlackButton {
  type: 'button';
  action_id: string;
  text: SlackText;
  value: string;
  style?: 'primary' | 'danger';
}
export type SlackBlock =
  | { type: 'header'; text: SlackText }
  | { type: 'section'; text?: SlackText; fields?: SlackText[] }
  | { type: 'context'; elements: SlackText[] }
  | { type: 'actions'; block_id: string; elements: SlackButton[] }
  | { type: 'divider' };

export interface SlackMessage {
  /** Notification / accessibility fallback text (Slack requires it alongside blocks). */
  text: string;
  blocks: SlackBlock[];
}

/** The team fields the renderer uses. Pass the owning team to enable the on-call mention and team name. */
export type RenderTeam = Pick<Team, 'id' | 'name' | 'onCallSlackGroup'>;

// ---------------------------------------------------------------- labels
const TIER_LABEL: Readonly<Record<PriorityTier, string>> = {
  critical: ':red_circle: Critical',
  high: ':large_orange_circle: High',
  medium: ':large_yellow_circle: Medium',
  low: ':white_circle: Low',
};

const STATE_LABEL: Readonly<Record<FindingState, string>> = {
  NEW: 'New',
  NOT_AFFECTED: 'Not affected',
  AFFECTED: 'Affected',
  NEEDS_HUMAN: 'Needs human review',
  FIX_AVAILABLE: 'Fix available',
  PR_OPEN: 'Fix PR open',
  AUTO_MERGED: 'Fix auto-merged',
  AWAITING_REVIEW: 'Fix awaiting review',
  FIXED: 'Fixed',
};

const KIND_LABEL: Readonly<Record<NotificationKind, string>> = {
  affected: 'Affected finding',
  needs_human: 'Needs a human verdict',
  awaiting_review: 'Fix awaiting review',
  state_changed: 'Status update',
  fixed: 'Fixed',
  digest: 'Digest',
};

const ACTION_ORDER: readonly NotificationAction[] = ['not_affected', 'take_it'];

const BUTTON: Readonly<Record<NotificationAction, { label: string; style?: 'primary' | 'danger' }>> = {
  not_affected: { label: 'Not affected' },
  take_it: { label: 'Take it', style: 'primary' },
};

export const AI_ASSISTED_LABEL = ':robot_face: *AI-assisted*: parts of this assessment were produced by AI. Verify before acting.';

// ---------------------------------------------------------------- helpers
/** Escapes the three control characters Slack mrkdwn interprets (`&`, `<`, `>`). */
export function escapeMrkdwn(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** Inline code span; backticks inside the value would break out of the span, so they are dropped. */
function code(s: string): string {
  return '`' + escapeMrkdwn(s.replace(/`/g, '')) + '`';
}

function truncate(s: string, max: number): string {
  return s.length <= max ? s : s.slice(0, max - 1) + '…';
}

/** Slack user-group ids are like "S0123ABCD". Anything else is stripped to avoid breaking the `<!subteam^…>` syntax. */
function subteamMention(groupId: string): string | null {
  const id = groupId.replace(/[^A-Za-z0-9]/g, '');
  return id ? `<!subteam^${id}>` : null;
}

function advisoryLink(id: string): string {
  return `<https://osv.dev/vulnerability/${encodeURIComponent(id)}|${escapeMrkdwn(id)}>`;
}

// ---------------------------------------------------------------- renderer
/**
 * Renders one finding notification. `team` is optional: without it the message shows the owning team id
 * and cannot @-mention the on-call group (e.g. on `chat.update`, where a mention would not re-notify anyway).
 */
export function renderSlackMessage(event: NotificationEvent, team?: RenderTeam): SlackMessage {
  const f = event.finding;
  const pkg = `${f.asset.name}@${f.asset.version}`;
  const tier = f.priority.tier;
  const teamLabel = team?.name ?? f.owner.teamId;
  const mention = event.mentionOnCall && team?.onCallSlackGroup ? subteamMention(team.onCallSlackGroup) : null;

  const blocks: SlackBlock[] = [];
  blocks.push({
    type: 'header',
    text: { type: 'plain_text', text: truncate(`${f.advisoryId} in ${pkg}`, 150), emoji: true },
  });

  if (mention) {
    blocks.push({
      type: 'section',
      text: { type: 'mrkdwn', text: `${mention} ${TIER_LABEL[tier]} finding for team *${escapeMrkdwn(teamLabel)}*` },
    });
  }

  const aliases = [...new Set(f.aliases)].filter((a) => a !== f.advisoryId).sort();
  const advisoryField = aliases.length
    ? `*Advisory*\n${advisoryLink(f.advisoryId)} (${aliases.map(escapeMrkdwn).join(', ')})`
    : `*Advisory*\n${advisoryLink(f.advisoryId)}`;

  blocks.push({
    type: 'section',
    fields: [
      { type: 'mrkdwn', text: truncate(advisoryField, 2000) },
      { type: 'mrkdwn', text: truncate(`*Package*\n${code(pkg)}`, 2000) },
      { type: 'mrkdwn', text: truncate(`*Target*\n${code(f.targetRef)}`, 2000) },
      { type: 'mrkdwn', text: `*Priority*\n${TIER_LABEL[tier]} (${f.priority.score}/100)` },
      { type: 'mrkdwn', text: `*State*\n${STATE_LABEL[f.state]}` },
      { type: 'mrkdwn', text: truncate(`*Team*\n${escapeMrkdwn(teamLabel)}`, 2000) },
    ],
  });

  const context: SlackText[] = [{ type: 'mrkdwn', text: truncate(`${KIND_LABEL[event.kind]} · finding ${code(f.id)}`, 2000) }];
  if (event.aiDerived) context.push({ type: 'mrkdwn', text: AI_ASSISTED_LABEL });
  blocks.push({ type: 'context', elements: context });

  const actions = ACTION_ORDER.filter((a) => event.actions.includes(a));
  if (actions.length) {
    blocks.push({
      type: 'actions',
      block_id: SLACK_ACTIONS_BLOCK_ID,
      elements: actions.map((a): SlackButton => {
        const b = BUTTON[a];
        return {
          type: 'button',
          action_id: SLACK_ACTION_IDS[a],
          text: { type: 'plain_text', text: b.label, emoji: true },
          value: f.id,
          ...(b.style ? { style: b.style } : {}),
        };
      }),
    });
  }

  const textParts = [
    mention,
    `[${tier.toUpperCase()}] ${f.advisoryId} in ${pkg} (${f.targetRef}): ${STATE_LABEL[f.state]}`,
    event.aiDerived ? '(AI-assisted)' : null,
  ].filter((p): p is string => p !== null);
  // `mention` is already Slack syntax; escape everything else.
  const text = textParts.map((p) => (p === mention ? p : escapeMrkdwn(p))).join(' ');

  return { text, blocks };
}
