import type { Clock, Logger, PersonalRefStore } from '@cvecatcher/contracts';
import type { AssignSignal, HumanVerdictSignal } from '@cvecatcher/contracts/temporal';
import { findingBelongsTo, type TenantRouting } from './routing.js';
import { verifySlackSignature } from './signatures.js';
import type { TemporalGateway } from './temporal.js';
import { DEFAULT_SIGNAL_ROUTES, emptyOutcome, json, SIGNAL_NAMES, type BridgeResponse, type InboundRequest, type SignalRoutes } from './types.js';

export interface SlackInteractionDeps {
  /** The Slack app's signing secret. */
  signingSecret: string;
  routing: TenantRouting;
  gateway: TemporalGateway;
  personalRefs: PersonalRefStore;
  clock: Clock;
  logger: Logger;
  routes?: SignalRoutes;
  /** Allowed clock skew for X-Slack-Request-Timestamp. Default 300s. */
  windowSec?: number;
}

/** action_ids rendered by the Slack notifier; value = finding id. */
export const SLACK_ACTIONS = { notAffected: 'vc_not_affected', takeIt: 'vc_take_it' } as const;

interface SlackPayload {
  type?: string;
  team?: { id?: string } | null;
  user?: { id?: string; team_id?: string };
  actions?: { action_id?: string; value?: string }[];
}

export class SlackInteractionHandler {
  private readonly routes: SignalRoutes;
  constructor(private readonly deps: SlackInteractionDeps) {
    this.routes = deps.routes ?? DEFAULT_SIGNAL_ROUTES;
  }

  async handle(req: InboundRequest): Promise<BridgeResponse> {
    const log = this.deps.logger.child({ source: 'slack' });
    const v = verifySlackSignature(this.deps.signingSecret, req.rawBody, req.headers['x-slack-request-timestamp'], req.headers['x-slack-signature'], this.deps.clock.now(), this.deps.windowSec);
    if (!v.ok) {
      log.warn('slack interaction rejected', { reason: v.reason });
      return json(401, { error: v.reason === 'stale' ? 'stale request' : 'invalid signature' });
    }
    let payload: SlackPayload;
    try {
      const raw = new URLSearchParams(req.rawBody.toString('utf8')).get('payload');
      if (!raw) return json(400, { error: 'missing payload' });
      payload = JSON.parse(raw) as SlackPayload;
    } catch {
      return json(400, { error: 'invalid payload' });
    }
    if (payload.type !== 'block_actions') return json(200, { ok: true, ignored: `type ${payload.type ?? 'unknown'}` });
    const actions = (payload.actions ?? []).filter((a) => a.action_id === SLACK_ACTIONS.notAffected || a.action_id === SLACK_ACTIONS.takeIt);
    if (actions.length === 0) return json(200, { ok: true, ignored: 'no cvecatcher action' });

    const teamId = payload.team?.id ?? payload.user?.team_id;
    const tenantId = teamId ? await this.deps.routing.tenantForSlackTeam(teamId) : null;
    if (!tenantId) {
      log.warn('slack interaction for unknown team');
      return json(404, { error: 'unknown tenant' });
    }
    const slackUserId = payload.user?.id;
    if (!slackUserId) return json(400, { error: 'missing user' });
    // The raw Slack user id goes only into the PersonalRefStore; everything downstream sees the ref id.
    const actorRef = await this.deps.personalRefs.ref(tenantId, 'slack', slackUserId);

    const out = emptyOutcome();
    const tlog = log.child({ tenant_id: tenantId, actorRef });
    for (const a of actions) {
      const findingId = a.value ?? '';
      if (!findingBelongsTo(findingId, tenantId)) {
        tlog.warn('slack action for a finding outside this tenant; ignored', { action: a.action_id });
        continue;
      }
      const [workflowId, signalName, arg] = a.action_id === SLACK_ACTIONS.notAffected
        ? [this.routes.humanVerdict(findingId), SIGNAL_NAMES.humanVerdict, { verdict: 'not_affected', actorRef } satisfies HumanVerdictSignal]
        : [this.routes.assign(findingId), SIGNAL_NAMES.assign, { actorRef } satisfies AssignSignal];
      const r = await this.deps.gateway.signal(tenantId, { workflowId, signalName, arg });
      if (r === 'delivered') out.signals++;
      else out.notRunning++;
      tlog.info('signal sent', { workflowId, signal: signalName, result: r });
    }
    return json(200, { ok: true, ...out });
  }
}
