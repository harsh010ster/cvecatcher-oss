import type { Bump, ReleaseRisk, ReleaseRiskClassifier, TenantContext, VersionScheme } from '@cvecatcher/contracts';
import { isAiEnabled, runCachedAiCall, type AiCallDeps } from '../cache/index.js';
import { loadPrompt, type PromptId } from '../prompts/index.js';

/** Shape of release-risk.v1.schema.json. */
export interface ReleaseRiskOutputV1 {
  breaking: boolean;
  areas: string[];
  confidence: number;
}

export interface AiReleaseRiskOptions extends AiCallDeps {
  /**
   * Bump computation for the package's ecosystem (VersionScheme.bumpType from packages/matching).
   * Defaults to `naiveBumpType`, which treats anything it cannot parse as major (fail closed).
   */
  bumpType?: VersionScheme['bumpType'];
  promptId?: Extract<PromptId, `release-risk.${string}`>;
  maxOutputTokens?: number;
}

export const RELEASE_NOTES_LIMITS = { maxFiles: 1, maxBytes: 20_000 } as const;

/** Dotted-numeric bump ("v1.2.3", "2.25", "1.0.0-rc.1"). Unparseable or downgrade = major (conservative). */
export function naiveBumpType(from: string, to: string): Bump {
  const parse = (v: string) => {
    const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(v.trim());
    return m ? [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)] as const : null;
  };
  const a = parse(from), b = parse(to);
  if (!a || !b) return 'major';
  if (a[0] !== b[0]) return 'major';
  if (a[1] !== b[1]) return b[1] > a[1] ? 'minor' : 'major';
  return b[2] >= a[2] ? 'patch' : 'major';
}

/** Result when AI cannot be used: never unlocks auto-merge (confidence 0, source "none"). */
export function noAiReleaseRisk(bump: Bump): ReleaseRisk {
  return { breaking: bump === 'major', areas: [], confidence: 0, source: 'none' };
}

/** Truncates text to at most `maxBytes` UTF-8 bytes on a line boundary. */
function truncateUtf8(text: string, maxBytes: number): { text: string; truncated: boolean } {
  const enc = new TextEncoder();
  if (enc.encode(text).length <= maxBytes) return { text, truncated: false };
  const out: string[] = [];
  let bytes = 0;
  for (const line of text.split('\n')) {
    const add = enc.encode(line).length + (out.length ? 1 : 0);
    if (bytes + add > maxBytes) break;
    out.push(line);
    bytes += add;
  }
  return { text: out.join('\n'), truncated: true };
}

/**
 * AI release-note risk classifier. Same flow as AI reachability: Redactor -> verdict cache -> budget -> provider
 * -> AiCallLog. With AI disabled, out of budget, unredactable or empty notes, or malformed output it returns
 * `{ breaking: bump === 'major', areas: [], confidence: 0, source: 'none' }` so auto-merge stays blocked.
 */
export class AiReleaseRiskClassifier implements ReleaseRiskClassifier {
  private readonly bumpType: VersionScheme['bumpType'];
  private readonly promptId: PromptId;
  private readonly maxOutputTokens: number;

  constructor(private readonly deps: AiReleaseRiskOptions) {
    this.bumpType = deps.bumpType ?? naiveBumpType;
    this.promptId = deps.promptId ?? 'release-risk.v1';
    this.maxOutputTokens = deps.maxOutputTokens ?? 512;
  }

  async classify(ctx: TenantContext, input: { packageName: string; from: string; to: string; notes: string }): Promise<ReleaseRisk> {
    let bump: Bump;
    try { bump = this.bumpType(input.from, input.to); } catch { bump = 'major'; }
    const fallback = noAiReleaseRisk(bump);
    if (!isAiEnabled(this.deps.provider)) return fallback;
    const log = ctx.logger.child({ component: 'ai-release-risk', package: input.packageName, from: input.from, to: input.to });
    if (!input.notes.trim()) {
      log.info('no release notes; skipping AI');
      return fallback;
    }

    const prompt = await loadPrompt(this.promptId);
    const { text, truncated } = truncateUtf8(input.notes, RELEASE_NOTES_LIMITS.maxBytes);
    const outcome = await runCachedAiCall<ReleaseRiskOutputV1>(this.deps, {
      tenantId: ctx.tenantId,
      purpose: 'release-risk',
      logger: log,
      prompt,
      bundle: {
        files: [{ path: 'RELEASE_NOTES.md', startLine: 1, content: text }],
        notes: [
          `package: ${input.packageName}`,
          `upgrade: ${input.from} -> ${input.to} (${bump} bump)`,
          ...(truncated ? ['release notes were truncated'] : []),
        ],
      },
      limits: RELEASE_NOTES_LIMITS,
      subject: { advisoryId: 'release-risk', purlOrCpe: `${input.packageName}@${input.from}->${input.to}` },
      maxOutputTokens: this.maxOutputTokens,
    });

    if (outcome.status !== 'cached' && outcome.status !== 'called') return fallback;
    const out = outcome.answer.output;
    const areas = [...new Set(out.areas.map((a) => a.trim()).filter(Boolean))].sort();
    return {
      // Major bumps are still blocked by the auto-merge policy (allowedBumps); AI does not override that.
      breaking: out.breaking,
      areas,
      confidence: out.confidence,
      source: 'ai',
      modelId: outcome.answer.modelId,
      promptHash: outcome.answer.promptHash,
    };
  }
}
