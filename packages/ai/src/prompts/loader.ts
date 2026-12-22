import { readFile } from 'node:fs/promises';
import { canonicalJson, sha256Hex } from '@cvecatcher/contracts';
import type { JsonSchema } from './schema.js';

/** Known prompt ids. A new prompt version is a new pair of files (`<id>.md` + `<id>.schema.json`), never an edit. */
export const PROMPT_IDS = ['reachability.v1', 'release-risk.v1'] as const;
export type PromptId = (typeof PROMPT_IDS)[number];

export interface LoadedPrompt {
  id: PromptId;
  /** The prompt file name, e.g. "reachability.v1.md". Part of every cache key and AiCallRecord. */
  promptVersion: string;
  /** System prompt text. Never logged or stored; only its hash is. */
  system: string;
  outputSchema: JsonSchema;
  /** sha256 of system text + canonical output schema. */
  promptHash: string;
}

const cache = new Map<PromptId, Promise<LoadedPrompt>>();

export function promptHashOf(system: string, outputSchema: JsonSchema): string {
  return sha256Hex(`${system}\u0000${canonicalJson(outputSchema)}`);
}

/** Loads a versioned prompt and its JSON output schema from this directory (memoised per process). */
export function loadPrompt(id: PromptId): Promise<LoadedPrompt> {
  if (!PROMPT_IDS.includes(id)) return Promise.reject(new Error(`unknown prompt ${String(id)}`));
  let p = cache.get(id);
  if (!p) {
    p = (async () => {
      const promptVersion = `${id}.md`;
      const [system, schemaText] = await Promise.all([
        readFile(new URL(`./${promptVersion}`, import.meta.url), 'utf8'),
        readFile(new URL(`./${id}.schema.json`, import.meta.url), 'utf8'),
      ]);
      const outputSchema = JSON.parse(schemaText) as JsonSchema;
      return { id, promptVersion, system, outputSchema, promptHash: promptHashOf(system, outputSchema) };
    })();
    p.catch(() => cache.delete(id));
    cache.set(id, p);
  }
  return p;
}
