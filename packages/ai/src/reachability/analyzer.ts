import {
  canonicalJson, sha256Hex,
  type Evidence, type ReachabilityAnalyzer, type ReachabilityRequest, type Verdict, type VexJustification,
} from '@cvecatcher/contracts';
import { isAiEnabled, runCachedAiCall, type AiCallDeps } from '../cache/index.js';
import { loadPrompt, type PromptId } from '../prompts/index.js';
import { NodeCheckoutReader, type CheckoutReader } from './checkout.js';
import { buildSnippetBundle, SNIPPET_LIMITS } from './snippets.js';

/** Shape of reachability.v1.schema.json. */
export interface ReachabilityOutputV1 {
  verdict: 'affected' | 'not_affected' | 'unknown';
  justification?: VexJustification;
  confidence: number;
  evidence: { kind: 'call_path' | 'symbol_absent' | 'config' | 'note'; file?: string; line?: number; detail: string }[];
}

export interface AiReachabilityOptions extends AiCallDeps {
  /** Defaults to the filesystem reader. */
  checkout?: CheckoutReader;
  /** Below this the verdict becomes needs_human. Default 0.8. */
  confidenceThreshold?: number;
  promptId?: Extract<PromptId, `reachability.${string}`>;
  maxOutputTokens?: number;
}

export const AI_REACHABILITY_KEY = 'ai-reachability' as const;

/**
 * AI fallback reachability analyzer (key "ai-reachability"). Runs after the deterministic analyzers.
 * Flow: minimal snippet bundle -> Redactor -> verdict cache -> tenant budget -> provider -> AiCallLog.
 * Output is always labelled source "ai"; below the confidence threshold it is a needs_human verdict.
 * Redaction failure or an exhausted budget yields needs_human without sending anything.
 */
export class AiReachabilityAnalyzer implements ReachabilityAnalyzer {
  readonly key = AI_REACHABILITY_KEY;
  private readonly checkout: CheckoutReader;
  private readonly threshold: number;
  private readonly promptId: PromptId;
  private readonly maxOutputTokens: number;

  constructor(private readonly deps: AiReachabilityOptions) {
    this.checkout = deps.checkout ?? new NodeCheckoutReader();
    this.threshold = deps.confidenceThreshold ?? 0.8;
    this.promptId = deps.promptId ?? 'reachability.v1';
    this.maxOutputTokens = deps.maxOutputTokens ?? 1024;
  }

  supports(req: ReachabilityRequest): boolean {
    return isAiEnabled(this.deps.provider) && !!req.checkoutPath && req.finding.asset.kind === 'package';
  }

  async analyze(req: ReachabilityRequest): Promise<Verdict | null> {
    const { ctx, finding, advisory } = req;
    if (!this.supports(req)) return null;
    const log = ctx.logger.child({ analyzer: this.key, finding_id: finding.id, advisory_id: advisory.id });
    const prompt = await loadPrompt(this.promptId);
    const bundle = await buildSnippetBundle({ reader: this.checkout, checkoutPath: req.checkoutPath!, advisory, asset: finding.asset, limits: SNIPPET_LIMITS });
    if (!bundle.files.length) {
      log.info('no source files reference the package or its vulnerable symbols; inconclusive');
      return null;
    }
    const asset = finding.asset;
    const purlOrCpe = asset.purl ?? asset.cpe ?? `${asset.ecosystem ?? 'unknown'}:${asset.name}@${asset.version}`;

    const outcome = await runCachedAiCall<ReachabilityOutputV1>(this.deps, {
      tenantId: ctx.tenantId,
      purpose: 'reachability',
      findingId: finding.id,
      logger: log,
      prompt,
      bundle,
      limits: SNIPPET_LIMITS,
      subject: { advisoryId: advisory.id, purlOrCpe },
      maxOutputTokens: this.maxOutputTokens,
    });

    const fallbackInputHash = () => sha256Hex(canonicalJson({ advisoryId: advisory.id, purlOrCpe, promptVersion: prompt.promptVersion }));
    switch (outcome.status) {
      case 'disabled':
        return null;
      case 'redaction_failed':
        return this.needsHuman(fallbackInputHash(), 'AI reachability skipped: input could not be redacted safely; nothing was sent');
      case 'over_budget':
        return this.needsHuman(outcome.inputHash, outcome.reason === 'ai_disabled'
          ? 'AI reachability skipped: tenant has no AI token budget'
          : 'AI reachability skipped: monthly AI token budget exhausted');
      case 'invalid_output':
        return { ...this.needsHuman(outcome.inputHash, 'AI reachability returned malformed output'), source: 'ai', modelId: outcome.modelId, promptHash: outcome.promptHash };
      case 'cached':
      case 'called':
        return this.toVerdict(outcome.answer.output, outcome.answer.modelId, outcome.answer.promptHash, outcome.inputHash, new Set(outcome.redactedPaths));
    }
  }

  private needsHuman(inputHash: string, detail: string): Verdict {
    return { verdict: 'needs_human', confidence: 0, evidence: [{ kind: 'note', detail }], source: 'deterministic', analyzer: this.key, inputHash };
  }

  /** Maps schema-valid model output to a Verdict. Evidence may only cite files that were actually sent. */
  private toVerdict(out: ReachabilityOutputV1, modelId: string, promptHash: string, inputHash: string, sentPaths: Set<string>): Verdict {
    const evidence: Evidence[] = out.evidence.map((e) => {
      const cited = e.file !== undefined && sentPaths.has(e.file);
      return {
        kind: e.kind,
        ...(cited ? { file: e.file } : {}),
        ...(cited && e.line !== undefined ? { line: e.line } : {}),
        detail: e.file !== undefined && !cited ? `${e.detail} (unverified file reference dropped)` : e.detail,
      };
    });
    const base = { confidence: out.confidence, source: 'ai' as const, analyzer: this.key, modelId, promptHash, inputHash };
    const decided = out.verdict !== 'unknown' && out.confidence >= this.threshold && (out.verdict !== 'not_affected' || !!out.justification);
    if (!decided) {
      const why = out.verdict === 'unknown' ? 'AI could not decide'
        : out.confidence < this.threshold ? `AI suggested ${out.verdict} with confidence ${out.confidence} (below ${this.threshold})`
        : 'AI suggested not_affected without a VEX justification';
      return { verdict: 'needs_human', evidence: [...evidence, { kind: 'note', detail: why }], ...base };
    }
    return {
      verdict: out.verdict as 'affected' | 'not_affected',
      ...(out.verdict === 'not_affected' ? { justification: out.justification! } : {}),
      evidence,
      ...base,
    };
  }
}
