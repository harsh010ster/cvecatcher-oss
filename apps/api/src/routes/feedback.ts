/**
 * WP-106 in-product feedback.
 * - POST /v1/feedback: "Is this finding wrong?" (advisory id, ecosystem and a reason: public data only), a thumbs
 *   up/down on the report, a one-line comment, or a suggestion: a feature request or a problem report
 *   (`topic`: feature | problem) with one short line of text, redacted like comments before it is stored. Stored as a
 *   FeedbackEntry under the caller's pseudonymous actor (HMAC of the user id), never the user id, email, repo or
 *   package path. Insights only ever show suggestion counts, themes and vocabulary keywords, never the text.
 *
 * Registration: `...feedbackRoutes({ store: new PgTelemetryStore(db), sink, actor: actorHasher(pepper) })`
 * from @cvecatcher/telemetry. The ports below are structural so apps/api does not need the dependency until then.
 */
import { ECOSYSTEMS, type EventSink, type FeedbackEntry, type ProductEvent } from '@cvecatcher/contracts';
import type { Principal } from '../auth/principal.js';
import { HttpError, readJson, requireRecord } from '../http.js';
import type { Permission } from '../rbac.js';
import type { Route } from '../router.js';

// TODO(contract-change): FeedbackStore (and the reason list) belong in @cvecatcher/contracts next to FeedbackEntry.
// TODO(contract-change, WP-116): FeedbackEntry['kind'] gains 'suggestion' and FeedbackEntry gains `topic`; mirrored here.
export const SUGGESTION_TOPIC_VALUES = ['feature', 'problem'] as const;
export type SuggestionTopic = (typeof SUGGESTION_TOPIC_VALUES)[number];
export type FeedbackKind = FeedbackEntry['kind'] | 'suggestion';
/** FeedbackEntry plus the WP-116 suggestion kind and topic (@cvecatcher/telemetry's TelemetryFeedbackEntry). */
export type FeedbackInput = Omit<FeedbackEntry, 'kind'> & { kind: FeedbackKind; topic?: SuggestionTopic };

/** @cvecatcher/telemetry's PgTelemetryStore satisfies this. It throws an error with `invalid: true` for bad input. */
export interface FeedbackStore {
  insertFeedback(entry: FeedbackInput): Promise<FeedbackInput>;
}

export const FEEDBACK_PERMISSION: Permission = 'findings.read';
export const FEEDBACK_REASON_VALUES = ['not-used', 'wrong-version', 'already-fixed', 'not-exploitable', 'other'] as const;
export const FEEDBACK_MAX_TEXT = 280;
const KINDS = ['finding-wrong', 'thumbs', 'comment', 'suggestion'] as const;
const FIELDS = new Set(['kind', 'advisoryId', 'ecosystem', 'reason', 'rating', 'text', 'topic', 'surface']);
/** Where the feedback was given (enumerations of @cvecatcher/telemetry's `surface` prop). */
export const FEEDBACK_SURFACES = ['finding', 'report', 'onboarding', 'settings'] as const;
type Surface = (typeof FEEDBACK_SURFACES)[number];
const ADVISORY_RE = /^[A-Za-z][A-Za-z0-9._:-]{2,63}$/;

export interface FeedbackRouteOptions {
  store: FeedbackStore;
  /** Also records feedback_given / finding_reported_wrong (fire-and-forget). */
  sink?: EventSink;
  /** HMAC(user id, server pepper): telemetry's actorHasher(pepper). */
  actor: (userId: string) => string;
  /** Per-actor limit. Default 30 entries per hour. */
  rateLimit?: { max: number; windowMs: number };
}

/** The person behind the request: the session user id (hosted) or the pseudonymous personal ref (self-hosted OIDC). */
async function personOf(p: Principal): Promise<string> {
  return p.session?.userId ?? (await p.actorRef());
}

function parseBody(raw: unknown): Omit<FeedbackInput, 'tenantId' | 'actor' | 'at'> & { surface?: Surface } {
  const b = requireRecord(raw);
  for (const k of Object.keys(b)) if (!FIELDS.has(k)) throw new HttpError(400, `unknown field ${k.slice(0, 40)}`);
  if (typeof b.kind !== 'string' || !(KINDS as readonly string[]).includes(b.kind)) throw new HttpError(400, `kind must be one of ${KINDS.join(', ')}`);
  const kind = b.kind as FeedbackKind;
  const out: ReturnType<typeof parseBody> = { kind };
  if (b.surface !== undefined) {
    if (typeof b.surface !== 'string' || !(FEEDBACK_SURFACES as readonly string[]).includes(b.surface)) throw new HttpError(400, `surface must be one of ${FEEDBACK_SURFACES.join(', ')}`);
    out.surface = b.surface as Surface;
  }
  if (b.topic !== undefined && kind !== 'suggestion') throw new HttpError(400, 'only a suggestion takes a topic');
  if (kind === 'finding-wrong') {
    if (typeof b.advisoryId !== 'string' || !ADVISORY_RE.test(b.advisoryId)) throw new HttpError(400, 'advisoryId is required (an advisory id such as GHSA-... or CVE-...)');
    if (typeof b.reason !== 'string' || !(FEEDBACK_REASON_VALUES as readonly string[]).includes(b.reason)) throw new HttpError(400, `reason must be one of ${FEEDBACK_REASON_VALUES.join(', ')}`);
    if (b.ecosystem !== undefined && (typeof b.ecosystem !== 'string' || !(ECOSYSTEMS as readonly string[]).includes(b.ecosystem))) throw new HttpError(400, 'ecosystem is unknown');
    if (b.rating !== undefined) throw new HttpError(400, 'finding-wrong takes no rating');
    out.advisoryId = b.advisoryId;
    out.reason = b.reason as FeedbackEntry['reason'];
    if (b.ecosystem !== undefined) out.ecosystem = b.ecosystem as string;
  } else if (kind === 'thumbs') {
    if (b.rating !== 1 && b.rating !== -1) throw new HttpError(400, 'rating must be 1 or -1');
    if (b.reason !== undefined || b.advisoryId !== undefined) throw new HttpError(400, 'thumbs takes a rating and an optional comment');
    out.rating = b.rating;
  } else if (kind === 'suggestion') {
    if (typeof b.topic !== 'string' || !(SUGGESTION_TOPIC_VALUES as readonly string[]).includes(b.topic)) throw new HttpError(400, `topic must be one of ${SUGGESTION_TOPIC_VALUES.join(', ')}`);
    if (b.reason !== undefined || b.rating !== undefined || b.advisoryId !== undefined || b.ecosystem !== undefined) throw new HttpError(400, 'a suggestion takes a topic and text only');
    out.topic = b.topic as SuggestionTopic;
  } else if (b.reason !== undefined || b.rating !== undefined || b.advisoryId !== undefined) {
    throw new HttpError(400, 'comment takes text only');
  }
  if (b.text !== undefined) {
    if (typeof b.text !== 'string') throw new HttpError(400, 'text must be a string');
    if (b.text.length > FEEDBACK_MAX_TEXT * 4) throw new HttpError(400, `text is limited to ${FEEDBACK_MAX_TEXT} characters`);
    if (b.text.trim()) out.text = b.text;
  }
  if ((kind === 'comment' || kind === 'suggestion') && !out.text) throw new HttpError(400, 'text is required');
  return out;
}

export function feedbackRoutes(opts: FeedbackRouteOptions): Route[] {
  const limit = opts.rateLimit ?? { max: 30, windowMs: 3_600_000 };
  const recent = new Map<string, number[]>();
  const allow = (actor: string, now: number): boolean => {
    const list = (recent.get(actor) ?? []).filter((t) => now - t < limit.windowMs);
    if (list.length >= limit.max) {
      recent.set(actor, list);
      return false;
    }
    list.push(now);
    recent.set(actor, list);
    if (recent.size > 100_000) recent.delete(recent.keys().next().value as string);
    return true;
  };
  return [
    {
      method: 'POST',
      path: '/v1/feedback',
      permission: FEEDBACK_PERMISSION,
      async handler(ctx) {
        const body = parseBody(await readJson(ctx.req, 16 * 1024));
        const actor = opts.actor(await personOf(ctx.principal));
        const at = ctx.now();
        if (!allow(actor, Date.parse(at))) throw new HttpError(429, 'too much feedback at once; try again later');
        const { surface, ...fields } = body;
        let saved: FeedbackInput;
        try {
          saved = await opts.store.insertFeedback({ ...fields, tenantId: ctx.tenant.tenantId, actor, at });
        } catch (e) {
          if (e && typeof e === 'object' && (e as { invalid?: unknown }).invalid === true) throw new HttpError(400, 'feedback is invalid');
          throw e;
        }
        // Kind and enumerations only: never the text or the advisory id.
        await ctx.audit('feedback.given', { type: 'feedback', id: saved.kind }, { kind: saved.kind, ...(saved.reason ? { reason: saved.reason } : {}), ...(saved.topic ? { topic: saved.topic } : {}) });
        if (opts.sink) {
          const props: NonNullable<ProductEvent['props']> = { kind: saved.kind };
          if (saved.reason) props.reason = saved.reason;
          if (saved.rating) props.rating = saved.rating === 1 ? 'up' : 'down';
          if (saved.ecosystem) props.ecosystem = saved.ecosystem;
          if (saved.topic) props.topic = saved.topic;
          if (surface) props.surface = surface;
          const event: ProductEvent = { name: saved.kind === 'finding-wrong' ? 'finding_reported_wrong' : 'feedback_given', tenantId: saved.tenantId, actor, at, props };
          opts.sink.record(event).catch(() => ctx.logger.warn('product event dropped', { event: event.name }));
        }
        // The stored text is redacted; it is not echoed back (the client already has what the person typed).
        return { status: 201, json: { ok: true, kind: saved.kind, ...(saved.topic ? { topic: saved.topic } : {}) } };
      },
    },
  ];
}
