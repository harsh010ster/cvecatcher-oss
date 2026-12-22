/**
 * DEV/DOGFOOD ONLY integrations, enabled by explicit env vars and announced as startup warnings.
 * FileNotifier stands in for Slack (registered under the 'slack' key, so team routing is exercised unchanged):
 * one JSON line per post/update, with team, channel, finding, state and priority. No personal data.
 */
import { appendFile } from 'node:fs/promises';
import { sha256Hex, type MessageRef, type NotificationEvent, type Notifier, type Team, type TenantContext } from '@cvecatcher/contracts';

export class FileNotifier implements Notifier {
  readonly key = 'slack' as const;
  constructor(private readonly path: string, private readonly clock: { now(): Date } = { now: () => new Date() }) {}

  private line(op: 'post' | 'update', ref: MessageRef, e: NotificationEvent, team?: Team) {
    const f = e.finding;
    return JSON.stringify({
      at: this.clock.now().toISOString(), op, kind: e.kind, team: team?.id ?? f.owner.teamId, channel: ref.channel, messageId: ref.id,
      findingId: f.id, state: f.state, tier: f.priority.tier, score: f.priority.score, advisory: f.advisoryId,
      package: `${f.asset.name}@${f.asset.version}`, manifest: f.asset.location.manifestPath ?? null,
      fix: f.fix ? f.fix.targetVersion : null, aiDerived: e.aiDerived, mentionOnCall: e.mentionOnCall, actions: e.actions,
    }) + '\n';
  }

  async notify(_ctx: TenantContext, team: Team, event: NotificationEvent): Promise<MessageRef> {
    const ref: MessageRef = { provider: 'slack', channel: team.channels.slack ?? `#${team.id}`, id: `file-${sha256Hex(event.finding.id).slice(0, 16)}` };
    await appendFile(this.path, this.line('post', ref, event, team));
    return ref;
  }

  async update(_ctx: TenantContext, ref: MessageRef, event: NotificationEvent): Promise<void> {
    await appendFile(this.path, this.line('update', ref, event));
  }
}
