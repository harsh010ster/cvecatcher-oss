import { Ajv, type ErrorObject, type ValidateFunction } from 'ajv';
import { canonicalJson } from '@cvecatcher/contracts';

/**
 * JSON-schema validation of the model's tool input. One Ajv instance, compiled validators cached by
 * the canonical form of the schema (schemas are static per prompt version, so the cache stays small).
 */
const ajv = new Ajv({ allErrors: true, strict: false, validateFormats: false });
const cache = new Map<string, ValidateFunction>();

export type SchemaCheck = { ok: true } | { ok: false; issues: string[] };

export function compileSchema(schema: Record<string, unknown>): ValidateFunction {
  const key = canonicalJson(schema);
  let fn = cache.get(key);
  if (!fn) {
    fn = ajv.compile(schema);
    cache.set(key, fn);
  }
  return fn;
}

export function validateAgainstSchema(schema: Record<string, unknown>, value: unknown): SchemaCheck {
  const fn = compileSchema(schema);
  if (fn(value)) return { ok: true };
  return { ok: false, issues: describeErrors(fn.errors ?? []) };
}

/** Locations and keywords only: never echo the offending value (it may be model output about customer code). */
function describeErrors(errors: ErrorObject[]): string[] {
  return [...new Set(errors.map((e) => `${e.instancePath || '/'} ${e.keyword}`))].sort();
}

/**
 * True if the schema can be sent with `strict: true` on the tool definition: every object schema
 * declares `additionalProperties: false`. Strict mode rejects other schemas with a 400, so for
 * those we rely on local validation only.
 */
export function isStrictCompatible(schema: unknown): boolean {
  if (Array.isArray(schema)) return schema.every(isStrictCompatible);
  if (!schema || typeof schema !== 'object') return true;
  const s = schema as Record<string, unknown>;
  const isObject = s['type'] === 'object' || (Array.isArray(s['type']) && (s['type'] as unknown[]).includes('object')) || 'properties' in s;
  if (isObject && s['additionalProperties'] !== false) return false;
  return Object.entries(s).every(([k, v]) => (k === 'enum' || k === 'const' || k === 'default' || k === 'examples' ? true : isStrictCompatible(v)));
}
