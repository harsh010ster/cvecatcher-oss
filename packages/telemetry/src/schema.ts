/**
 * Product-event schema. An event passes only if its name is a ProductEventName and every prop is a known key with an
 * enumerated value, a count, a duration or a boolean. Free text never passes: there is no string prop that is not an
 * enumeration, so names, emails, URLs, paths, repo and package names cannot be stored even by mistake. A second,
 * independent check rejects any string that looks like personal or source data (defence in depth for future props).
 */
import {
  ECOSYSTEMS, GIT_PROVIDERS, LOGIN_PROVIDERS, type CoverageGap, type Ecosystem, type ProductEvent, type ProductEventName,
} from '@cvecatcher/contracts';

export const PRODUCT_EVENT_NAMES: readonly ProductEventName[] = [
  'signed_up', 'workspace_created', 'host_connected', 'repo_added', 'first_scan_completed', 'report_viewed',
  'finding_triaged', 'fix_pr_opened', 'fix_pr_merged', 'fix_pr_failed_ci', 'invite_sent', 'digest_opened', 'upgrade_clicked',
  'scan_completed', 'scan_failed', 'coverage_gap_seen',
  'feedback_given', 'finding_reported_wrong',
];

/** Events a person causes (the rest are system events). Weekly-active and retention count only these. */
export const HUMAN_EVENTS: ReadonlySet<ProductEventName> = new Set<ProductEventName>([
  'signed_up', 'workspace_created', 'host_connected', 'repo_added', 'report_viewed', 'finding_triaged', 'fix_pr_merged',
  'invite_sent', 'digest_opened', 'upgrade_clicked', 'feedback_given', 'finding_reported_wrong',
]);

/** The activation funnel, in order. */
export const FUNNEL_STEPS: readonly ProductEventName[] = [
  'workspace_created', 'host_connected', 'repo_added', 'first_scan_completed', 'report_viewed', 'finding_triaged',
];

export const FEEDBACK_REASONS = ['not-used', 'wrong-version', 'already-fixed', 'not-exploitable', 'other'] as const;
export const SCAN_FAILURE_REASONS = ['timeout', 'clone-failed', 'tool-failed', 'feed-failed', 'too-large', 'cancelled', 'other'] as const;
export const TRIAGE_STATES = ['not-affected', 'snooze', 'accepted-risk', 'assign', 'unsuppress', 'verdict'] as const;
export const DIGEST_LINKS = ['report', 'finding', 'fix', 'settings', 'unsubscribe'] as const;
/** CoverageGap['kind'] from contracts (domain.ts), plus 'other'. */
export const COVERAGE_GAP_KINDS = [
  'unread-manifest', 'unsupported-ecosystem', 'parse-error', 'unresolved-version', 'resolution-failed', 'no-version-scheme',
  'uncertain-match', 'advisory-source-unavailable', 'not-inventoried', 'other',
] as const satisfies readonly (CoverageGap['kind'] | 'other')[];

type PropSpec =
  | { type: 'enum'; values: readonly string[] }
  | { type: 'count' }
  | { type: 'duration' }
  | { type: 'bool' };

const ECO_VALUES: readonly string[] = [...ECOSYSTEMS, 'other'];

/** Every allowed prop key. Values outside the spec are rejected. */
export const PROP_SPECS: Readonly<Record<string, PropSpec>> = {
  provider: { type: 'enum', values: LOGIN_PROVIDERS },
  host: { type: 'enum', values: GIT_PROVIDERS },
  ecosystem: { type: 'enum', values: ECO_VALUES },
  plan: { type: 'enum', values: ['free', 'team', 'business', 'enterprise'] },
  reason: { type: 'enum', values: [...FEEDBACK_REASONS, ...SCAN_FAILURE_REASONS.filter((r) => r !== 'other')] },
  state: { type: 'enum', values: TRIAGE_STATES },
  link: { type: 'enum', values: DIGEST_LINKS },
  kind: { type: 'enum', values: ['finding-wrong', 'thumbs', 'comment', 'suggestion', ...COVERAGE_GAP_KINDS] },
  /** A suggestion's topic, chosen by the person. */
  topic: { type: 'enum', values: ['feature', 'problem'] },
  rating: { type: 'enum', values: ['up', 'down'] },
  surface: { type: 'enum', values: ['finding', 'report', 'digest', 'onboarding', 'settings'] },
  source: { type: 'enum', values: ['web', 'api', 'email', 'worker', 'webhook', 'schedule'] },
  trigger: { type: 'enum', values: ['manual', 'schedule', 'push', 'onboarding'] },
  durationMs: { type: 'duration' },
  components: { type: 'count' },
  gaps: { type: 'count' },
  findings: { type: 'count' },
  ecosystems: { type: 'count' },
  repos: { type: 'count' },
  count: { type: 'count' },
  first: { type: 'bool' },
  /** Fix_pr_merged by the auto-merge policy (not a person). */
  auto: { type: 'bool' },
  private: { type: 'bool' },
};

/** Per-ecosystem counts on scan events: `components.npm`, `gaps.pypi`. */
const PER_ECOSYSTEM_KEY = new RegExp(`^(components|gaps)\\.(${ECO_VALUES.map((e) => e.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})$`);

export const MAX_PROPS = 48;
export const MAX_COUNT = 1_000_000_000;
/** 7 days: nothing we measure legitimately takes longer. */
export const MAX_DURATION_MS = 7 * 24 * 3_600_000;
export const TENANT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
/** HMAC-SHA256 truncated to 128 bits, hex (see actor.ts). */
export const ACTOR_RE = /^[a-f0-9]{32}$/;

/**
 * Strings that look like personal or source data. Applied to every string value even when it is enumerated, so a
 * future enumeration that accidentally admits such a value still fails a test.
 */
const LOOKS_PERSONAL: readonly (readonly [string, RegExp])[] = [
  ['email', /[^\s@]+@[^\s@]+\.[^\s@]+/],
  ['url', /\b[a-z][a-z0-9+.-]*:\/\/|^www\.|\.(com|org|net|io|dev|app)\b/i],
  ['path', /[\\/]|\.\.|~|^[A-Za-z]:/],
  ['package', /^@|[@^~<>=]\d|\b(?:npm|pkg|purl):/i],
  ['file', /\.(json|lock|txt|toml|ya?ml|xml|gradle|ts|js|py|go|rs|java)$/i],
  ['secret', /\b(gh[pousr]_[A-Za-z0-9]{10,}|sk_(live|test)_|AKIA[0-9A-Z]{12,}|xox[abp]-)/],
  ['whitespace', /\s/],
];

export function looksPersonal(s: string): string | null {
  for (const [what, re] of LOOKS_PERSONAL) if (re.test(s)) return what;
  return null;
}

export class InvalidEventError extends Error {
  override readonly name = 'InvalidEventError';
  /** Which rule failed: never the offending value (it may be personal data). */
  constructor(readonly rule: string, readonly key?: string) {
    super(key ? `invalid product event: ${rule} (${key})` : `invalid product event: ${rule}`);
  }
}

function checkValue(key: string, spec: PropSpec, v: unknown): void {
  switch (spec.type) {
    case 'enum':
      if (typeof v !== 'string' || !spec.values.includes(v)) throw new InvalidEventError('value not in enumeration', key);
      if (looksPersonal(v)) throw new InvalidEventError('value looks like personal data', key);
      return;
    case 'count':
      if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > MAX_COUNT) throw new InvalidEventError('count must be a non-negative integer', key);
      return;
    case 'duration':
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > MAX_DURATION_MS) throw new InvalidEventError('duration out of range', key);
      return;
    case 'bool':
      if (typeof v !== 'boolean') throw new InvalidEventError('expected a boolean', key);
  }
}

export function propSpec(key: string): PropSpec | undefined {
  if (Object.prototype.hasOwnProperty.call(PROP_SPECS, key)) return PROP_SPECS[key];
  if (PER_ECOSYSTEM_KEY.test(key)) return { type: 'count' };
  return undefined;
}

/**
 * Validates and returns a normalised copy (durations rounded to ms, props sorted). Throws InvalidEventError naming the
 * rule and key, never the value.
 */
export function validateEvent(e: unknown): ProductEvent {
  if (!e || typeof e !== 'object' || Array.isArray(e)) throw new InvalidEventError('not an object');
  const ev = e as Record<string, unknown>;
  for (const k of Object.keys(ev)) if (!['name', 'tenantId', 'actor', 'at', 'props'].includes(k)) throw new InvalidEventError('unknown field', k);
  if (typeof ev.name !== 'string' || !(PRODUCT_EVENT_NAMES as readonly string[]).includes(ev.name)) throw new InvalidEventError('unknown event name');
  if (typeof ev.tenantId !== 'string' || !TENANT_ID_RE.test(ev.tenantId)) throw new InvalidEventError('invalid tenant id');
  if (ev.actor !== undefined && (typeof ev.actor !== 'string' || !ACTOR_RE.test(ev.actor))) throw new InvalidEventError('actor must be an HMAC, not a user id');
  if (typeof ev.at !== 'string' || Number.isNaN(Date.parse(ev.at))) throw new InvalidEventError('invalid timestamp');
  const out: ProductEvent = { name: ev.name as ProductEventName, tenantId: ev.tenantId, at: new Date(ev.at).toISOString() };
  if (ev.actor !== undefined) out.actor = ev.actor as string;
  if (ev.props !== undefined) {
    if (!ev.props || typeof ev.props !== 'object' || Array.isArray(ev.props)) throw new InvalidEventError('props must be an object');
    const entries = Object.entries(ev.props as Record<string, unknown>);
    if (entries.length > MAX_PROPS) throw new InvalidEventError('too many props');
    const props: Record<string, string | number | boolean> = {};
    for (const [k, v] of entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      const spec = propSpec(k);
      if (!spec) throw new InvalidEventError('unknown prop', looksPersonal(k) ? '<redacted>' : k.slice(0, 40));
      checkValue(k, spec, v);
      props[k] = spec.type === 'duration' ? Math.round(v as number) : (v as string | number | boolean);
    }
    if (entries.length) out.props = props;
  }
  return out;
}

/** Maps any ecosystem-like string onto the enumeration ('other' when unknown), for emitters. */
export function ecosystemOrOther(e: string | undefined | null): Ecosystem | 'other' {
  return e && (ECOSYSTEMS as readonly string[]).includes(e) ? (e as Ecosystem) : 'other';
}
