# @cvecatcher/notify

Notifier implementations (Slack) and the `notifyOwner` Temporal activity.

## Usage

```ts
import { FactoryRegistry, type Notifier, type NotifierKey } from '@cvecatcher/contracts';
import { FetchHttpClient } from '@cvecatcher/platform-core';
import { SlackNotifier, createNotifyActivities } from '@cvecatcher/notify';

const notifiers = new FactoryRegistry<NotifierKey, Notifier>('notifiers')
  .register(new SlackNotifier({ http: new FetchHttpClient(/* ... */), secrets }));

const activities = createNotifyActivities({
  notifiers,          // FactoryRegistry or Notifier[]
  teams,              // TeamRepository
  refs,               // NotificationRefRepository (stores the Slack channel id + ts per finding)
  context: (tenantId) => ({ tenantId, region, logger: logger.child({ tenant_id: tenantId }) }),
});
// register `activities` on the worker; workflows call notifyOwner(tenantId, event)
```

The Slack bot token is read per tenant from the `SecretStore` under `slack.bot_token` (`SLACK_BOT_TOKEN_SECRET`).
Required bot scopes: `chat:write` (plus `chat:write.public` if the bot is not invited to the channel).

## Design

- **`renderSlackMessage(event, team?)`** is a pure Block Kit renderer: header (advisory + `package@version`),
  fields (advisory with aliases and an osv.dev link, package, target, priority tier + score, state, team),
  a context line (event kind, finding id, and an **AI-assisted** label when `event.aiDerived`), and buttons
  `vc_not_affected` / `vc_take_it` whose `value` is the finding id (actions block id `vc_actions`).
  When `event.mentionOnCall` and the team has `onCallSlackGroup`, it adds `<!subteam^ID>` to the text and a section.
  Output is deterministic; all interpolated data is mrkdwn-escaped so a target ref cannot inject `<!channel>` or links.
- **No personal data**: only team and finding ids/names. `owner.matchedRule` (CODEOWNERS rules can name people)
  and `assigneeRef` are never rendered.
- **`SlackNotifier`** posts with `chat.postMessage` and returns `MessageRef { provider: 'slack', channel: <channel id>, id: <ts> }`;
  `update` calls `chat.update` on that channel/ts. `chat.update` doesn't re-notify, so updates don't re-render the mention.
  Errors: `SlackConfigError` (no token / no channel; permanent), `SlackApiError` (`ok:false`; `isPermanentSlackError()`
  says whether a retry can help), `SlackRateLimitedError` (HTTP 429, carries `Retry-After`). The token is never logged
  or included in error messages.
- **`notifyOwner`** resolves the owning team (falls back to `TeamRepository.defaultTeamId`), then for each notifier
  the team has a channel for:
  - existing `MessageRef` → update in place (always, so the message tracks the finding's state);
  - otherwise post a new message only if the policy allows it: `affected`/`digest` need tier ≥ `team.notifyThreshold`,
    `needs_human` and `awaiting_review` always post, `state_changed`/`fixed` never start a new message;
  - returns `{ sent }` = anything posted or updated.
  The ref is stored right after each post, so a Temporal retry after a partial failure updates rather than double-posts.

## Tests

`pnpm --filter @cvecatcher/notify test`: Block Kit snapshots, `notifierConformance('slack')`, Slack HTTP behaviour
via `RecordedHttpClient`, and the activity policy against the contracts fakes. Fully hermetic.
