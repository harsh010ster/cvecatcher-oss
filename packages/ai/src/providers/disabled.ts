import type { AiProvider, StructuredAiRequest, StructuredAiResponse } from '@cvecatcher/contracts';
import { AiDisabledError } from './errors.js';

/** Tenants that opted out of AI (and air-gapped deployments). Always throws; callers fall back to NEEDS_HUMAN. */
export class DisabledProvider implements AiProvider {
  readonly key = 'disabled' as const;
  readonly modelId = 'none';
  async complete<T>(_req: StructuredAiRequest): Promise<StructuredAiResponse<T>> {
    throw new AiDisabledError();
  }
}
