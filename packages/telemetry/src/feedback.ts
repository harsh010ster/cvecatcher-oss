/**
 * Feedback validation. A finding report carries the advisory id and ecosystem only (public data); comments and
 * suggestions are one line, length-capped, and emails, URLs, paths and tokens are redacted before anything is stored.
 */
import { ECOSYSTEMS, type FeedbackEntry } from '@cvecatcher/contracts';
import { ACTOR_RE, FEEDBACK_REASONS, TENANT_ID_RE } from './schema.js';

export const MAX_FEEDBACK_TEXT = 280;
export const ADVISORY_ID_RE = /^[A-Za-z][A-Za-z0-9._:-]{2,63}$/;

/** What a suggestion is about, chosen by the person (never inferred from the text). */
export const SUGGESTION_TOPICS = ['feature', 'problem'] as const;
export type SuggestionTopic = (typeof SUGGESTION_TOPICS)[number];

// TODO(contract-change): FeedbackEntry['kind'] gains 'suggestion' and FeedbackEntry gains `topic?: 'feature' | 'problem'`
//. Until contracts carry it, this package uses the widened shape below; a FeedbackEntry is always one.
export type FeedbackKind = FeedbackEntry['kind'] | 'suggestion';
export type TelemetryFeedbackEntry = Omit<FeedbackEntry, 'kind'> & { kind: FeedbackKind; topic?: SuggestionTopic };

export const FEEDBACK_KINDS: readonly FeedbackKind[] = ['finding-wrong', 'thumbs', 'comment', 'suggestion'];

export class InvalidFeedbackError extends Error {
  override readonly name = 'InvalidFeedbackError';
  /** Marker the API maps to 400 without importing this package. */
  readonly invalid = true;
  constructor(readonly rule: string) {
    super(`invalid feedback: ${rule}`);
  }
}

const REDACTIONS: readonly (readonly [RegExp, string])[] = [
  [/\b(gh[pousr]_[A-Za-z0-9]{10,}|sk_(live|test)_[A-Za-z0-9]+|AKIA[0-9A-Z]{12,}|xox[abp]-[A-Za-z0-9-]+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b/g, '[secret]'],
  [/[^\s@]+@[^\s@]+\.[^\s@]+/g, '[email]'],
  [/\b[a-z][a-z0-9+.-]*:\/\/\S+/gi, '[url]'],
  [/\bwww\.\S+/gi, '[url]'],
  [/(?:^|\s)(?:~|\.{1,2})?\/[^\s]+/g, ' [path]'],
  [/\b[A-Za-z]:\\\S+/g, '[path]'],
  [/\b\d{6,}\b/g, '[number]'],
];

/** One line, control characters removed, personal data patterns replaced, capped. */
export function redactFeedbackText(text: string): string {
  let s = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ');
  for (const [re, by] of REDACTIONS) s = s.replace(re, by);
  s = s.replace(/\s+/g, ' ').trim();
  return s.length > MAX_FEEDBACK_TEXT ? s.slice(0, MAX_FEEDBACK_TEXT - 1) + '…' : s;
}

/** Validates and normalises an entry; throws InvalidFeedbackError (rule only, never the value). */
export function validateFeedback(e: TelemetryFeedbackEntry): TelemetryFeedbackEntry {
  if (!TENANT_ID_RE.test(e.tenantId)) throw new InvalidFeedbackError('invalid tenant id');
  if (!ACTOR_RE.test(e.actor)) throw new InvalidFeedbackError('actor must be an HMAC');
  if (!FEEDBACK_KINDS.includes(e.kind)) throw new InvalidFeedbackError('unknown kind');
  if (Number.isNaN(Date.parse(e.at))) throw new InvalidFeedbackError('invalid timestamp');
  const out: TelemetryFeedbackEntry = { tenantId: e.tenantId, actor: e.actor, kind: e.kind, at: new Date(e.at).toISOString() };
  if (e.advisoryId !== undefined) {
    if (!ADVISORY_ID_RE.test(e.advisoryId)) throw new InvalidFeedbackError('invalid advisory id');
    out.advisoryId = e.advisoryId;
  }
  if (e.ecosystem !== undefined) {
    if (!(ECOSYSTEMS as readonly string[]).includes(e.ecosystem)) throw new InvalidFeedbackError('unknown ecosystem');
    out.ecosystem = e.ecosystem;
  }
  if (e.reason !== undefined) {
    if (!(FEEDBACK_REASONS as readonly string[]).includes(e.reason)) throw new InvalidFeedbackError('unknown reason');
    out.reason = e.reason;
  }
  if (e.rating !== undefined) {
    if (e.rating !== 1 && e.rating !== -1) throw new InvalidFeedbackError('rating must be 1 or -1');
    out.rating = e.rating;
  }
  if (e.topic !== undefined) {
    if (!(SUGGESTION_TOPICS as readonly string[]).includes(e.topic)) throw new InvalidFeedbackError('unknown topic');
    out.topic = e.topic;
  }
  if (e.text !== undefined) {
    if (typeof e.text !== 'string') throw new InvalidFeedbackError('text must be a string');
    const t = redactFeedbackText(e.text);
    if (t) out.text = t;
  }
  if (out.topic !== undefined && out.kind !== 'suggestion') throw new InvalidFeedbackError('only a suggestion takes a topic');
  switch (out.kind) {
    case 'finding-wrong':
      if (!out.advisoryId || !out.reason) throw new InvalidFeedbackError('finding-wrong needs an advisory id and a reason');
      if (out.rating !== undefined) throw new InvalidFeedbackError('finding-wrong takes no rating');
      break;
    case 'thumbs':
      if (out.rating === undefined) throw new InvalidFeedbackError('thumbs needs a rating');
      if (out.reason !== undefined) throw new InvalidFeedbackError('thumbs takes no reason');
      break;
    case 'comment':
      if (!out.text) throw new InvalidFeedbackError('comment needs text');
      if (out.reason !== undefined || out.rating !== undefined) throw new InvalidFeedbackError('comment takes text only');
      break;
    case 'suggestion':
      if (!out.topic) throw new InvalidFeedbackError('suggestion needs a topic (feature or problem)');
      if (!out.text) throw new InvalidFeedbackError('suggestion needs text');
      if (out.reason !== undefined || out.rating !== undefined || out.advisoryId !== undefined || out.ecosystem !== undefined) {
        throw new InvalidFeedbackError('suggestion takes a topic and text only');
      }
      break;
  }
  return out;
}
