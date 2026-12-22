/**
 * Slack implementation of the `Notifier` contract (Slack Web API: chat.postMessage / chat.update).
 * One message per finding; later events edit that message in place via the stored MessageRef (channel + ts).
 */
import type { HttpClient, MessageRef, NotificationEvent, Notifier, SecretStore, Team, TenantContext } from '@cvecatcher/contracts';
import { renderSlackMessage, type SlackMessage } from './render.js';

/** SecretStore name of the tenant's Slack bot token (xoxb-…). */
export const SLACK_BOT_TOKEN_SECRET = 'slack.bot_token';
export const SLACK_API_BASE_URL = 'https://slack.com/api';

/** Slack answered `ok: false`. `slackError` is Slack's error code (e.g. "channel_not_found"); never contains the token. */
export class SlackApiError extends Error {
  constructor(readonly method: string, readonly slackError: string, readonly httpStatus: number) {
    super(`Slack ${method} failed: ${slackError} (HTTP ${httpStatus})`);
    this.name = 'SlackApiError';
  }
}

/** HTTP 429 from Slack. Retryable; Temporal's activity retry policy should back off at least `retryAfterSeconds`. */
export class SlackRateLimitedError extends Error {
  constructor(readonly method: string, readonly retryAfterSeconds: number) {
    super(`Slack ${method} rate limited; retry after ${retryAfterSeconds}s`);
    this.name = 'SlackRateLimitedError';
  }
}

/** Configuration problem on our side (no token, no Slack channel for the team). Retrying will not help. */
export class SlackConfigError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = 'SlackConfigError';
  }
}

/**
 * Slack error codes that will not succeed on retry. A worker can add these error names to
 * `nonRetryableErrorTypes`; `isPermanentSlackError(err)` tells callers which case they hit.
 */
export const SLACK_PERMANENT_ERRORS: readonly string[] = [
  'account_inactive', 'channel_not_found', 'invalid_auth', 'invalid_blocks', 'is_archived', 'message_not_found',
  'missing_scope', 'not_authed', 'not_in_channel', 'restricted_action', 'token_revoked', 'cant_update_message',
  'msg_too_long', 'no_text', 'invalid_arguments', 'too_many_attachments', 'edit_window_closed',
];

/** Error names a Temporal worker should treat as non-retryable for notify activities (in addition to contracts' NON_RETRYABLE). */
export const SLACK_NON_RETRYABLE_ERROR_TYPES = ['SlackConfigError'] as const;

export interface SlackNotifierOptions {
  http: HttpClient;
  secrets: SecretStore;
  /** Override for tests or a Slack-compatible proxy. Default https://slack.com/api */
  baseUrl?: string;
  timeoutMs?: number;
}

interface SlackResponse {
  ok: boolean;
  error?: string;
  channel?: string;
  ts?: string;
}

export class SlackNotifier implements Notifier {
  readonly key = 'slack' as const;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;

  constructor(private readonly opts: SlackNotifierOptions) {
    this.baseUrl = (opts.baseUrl ?? SLACK_API_BASE_URL).replace(/\/+$/, '');
    this.timeoutMs = opts.timeoutMs ?? 10_000;
  }

  async notify(ctx: TenantContext, team: Team, event: NotificationEvent): Promise<MessageRef> {
    const channel = team.channels.slack;
    if (!channel) throw new SlackConfigError(`Team ${team.id} has no Slack channel configured`);
    const msg = renderSlackMessage(event, team);
    const res = await this.call(ctx, 'chat.postMessage', { channel, ...msg, unfurl_links: false, unfurl_media: false });
    if (!res.ts) throw new SlackApiError('chat.postMessage', 'missing_ts_in_response', 200);
    const ref: MessageRef = { provider: 'slack', channel: res.channel ?? channel, id: res.ts };
    ctx.logger.info('slack message posted', { team_id: team.id, finding_id: event.finding.id, channel: ref.channel, ts: ref.id });
    return ref;
  }

  async update(ctx: TenantContext, ref: MessageRef, event: NotificationEvent): Promise<void> {
    if (ref.provider !== 'slack') throw new SlackConfigError(`SlackNotifier cannot update a ${ref.provider} message`);
    // chat.update never re-notifies, so the on-call mention (which needs the team) is not re-rendered here.
    const msg: SlackMessage = renderSlackMessage(event);
    await this.call(ctx, 'chat.update', { channel: ref.channel, ts: ref.id, ...msg });
    ctx.logger.info('slack message updated', { finding_id: event.finding.id, channel: ref.channel, ts: ref.id });
  }

  private async call(ctx: TenantContext, method: string, payload: Record<string, unknown>): Promise<SlackResponse> {
    const token = await this.opts.secrets.get(ctx.tenantId, SLACK_BOT_TOKEN_SECRET);
    if (!token) throw new SlackConfigError(`Secret "${SLACK_BOT_TOKEN_SECRET}" is not set for this tenant`);

    const resp = await this.opts.http.request({
      method: 'POST',
      url: `${this.baseUrl}/${method}`,
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json; charset=utf-8' },
      body: JSON.stringify(payload),
      timeoutMs: this.timeoutMs,
    });

    if (resp.status === 429) {
      const retryAfter = Number(headerValue(resp.headers, 'retry-after') ?? '1');
      ctx.logger.warn('slack rate limited', { method, retry_after_s: retryAfter });
      throw new SlackRateLimitedError(method, Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : 1);
    }

    let body: SlackResponse;
    try {
      body = JSON.parse(new TextDecoder().decode(resp.body)) as SlackResponse;
    } catch {
      throw new SlackApiError(method, 'invalid_json_response', resp.status);
    }
    if (resp.status >= 400 || !body.ok) {
      const code = body.error ?? `http_${resp.status}`;
      ctx.logger.warn('slack api error', { method, slack_error: code, http_status: resp.status });
      throw new SlackApiError(method, code, resp.status);
    }
    return body;
  }
}

/** True when retrying the same request cannot succeed. */
export function isPermanentSlackError(err: unknown): boolean {
  if (err instanceof SlackConfigError) return true;
  return err instanceof SlackApiError && SLACK_PERMANENT_ERRORS.includes(err.slackError);
}

function headerValue(headers: Record<string, string>, name: string): string | undefined {
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === name) return v;
  return undefined;
}
