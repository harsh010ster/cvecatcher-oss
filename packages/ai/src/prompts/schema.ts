/**
 * Minimal JSON-schema validator for the subset our prompt output schemas use
 * (type, enum, properties, required, additionalProperties:false, items, min/max, minLength/maxLength, maxItems).
 * Model output is untrusted input: every response is validated before it becomes a Verdict / ReleaseRisk.
 */
export type JsonSchema = {
  type?: 'object' | 'array' | 'string' | 'number' | 'integer' | 'boolean' | 'null';
  enum?: readonly unknown[];
  properties?: Record<string, JsonSchema>;
  required?: readonly string[];
  additionalProperties?: boolean;
  items?: JsonSchema;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  maxItems?: number;
  [k: string]: unknown;
};

export type SchemaValidation = { ok: true } | { ok: false; errors: string[] };

export function validateAgainstSchema(value: unknown, schema: JsonSchema): SchemaValidation {
  const errors: string[] = [];
  check(value, schema, '$', errors);
  return errors.length ? { ok: false, errors } : { ok: true };
}

function typeOf(v: unknown): string {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  return typeof v;
}

function check(v: unknown, s: JsonSchema, path: string, errors: string[]): void {
  if (s.type) {
    const t = typeOf(v);
    const ok =
      s.type === 'integer' ? typeof v === 'number' && Number.isInteger(v)
      : s.type === 'number' ? typeof v === 'number' && Number.isFinite(v)
      : t === s.type;
    if (!ok) { errors.push(`${path}: expected ${s.type}, got ${t}`); return; }
  }
  if (s.enum && !s.enum.some((e) => e === v)) errors.push(`${path}: not one of ${s.enum.join(', ')}`);
  if (typeof v === 'number') {
    if (s.minimum !== undefined && v < s.minimum) errors.push(`${path}: < ${s.minimum}`);
    if (s.maximum !== undefined && v > s.maximum) errors.push(`${path}: > ${s.maximum}`);
  }
  if (typeof v === 'string') {
    if (s.minLength !== undefined && v.length < s.minLength) errors.push(`${path}: shorter than ${s.minLength}`);
    if (s.maxLength !== undefined && v.length > s.maxLength) errors.push(`${path}: longer than ${s.maxLength}`);
  }
  if (Array.isArray(v)) {
    if (s.maxItems !== undefined && v.length > s.maxItems) errors.push(`${path}: more than ${s.maxItems} items`);
    if (s.items) v.forEach((item, i) => check(item, s.items!, `${path}[${i}]`, errors));
  }
  if (typeOf(v) === 'object') {
    const obj = v as Record<string, unknown>;
    for (const r of s.required ?? []) if (obj[r] === undefined) errors.push(`${path}.${r}: required`);
    for (const [k, val] of Object.entries(obj)) {
      const sub = s.properties?.[k];
      if (sub) check(val, sub, `${path}.${k}`, errors);
      else if (s.additionalProperties === false) errors.push(`${path}.${k}: not allowed`);
    }
  }
}
