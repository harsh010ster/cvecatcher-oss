/**
 * Properties every manifest/lockfile reader must hold on untrusted input:
 *  1. it returns, or throws a named parse error (ManifestParseError-like); never a TypeError, RangeError (stack
 *     overflow, invalid string length), ReferenceError, a bare Error/SyntaxError or a non-Error value;
 *  2. it finishes under a per-file time budget (linear in the input size);
 *  3. it never asks ManifestFiles for a path outside the checkout;
 *  4. its output is deterministic (same input -> byte-identical output or the same error) and well-formed.
 */
import { posix } from 'node:path';
import type { ManifestDeclaration } from '@cvecatcher/contracts';

export interface ManifestFiles {
  read(relPath: string): string | undefined;
  listDirs(relDir: string): string[];
}

export type Entry = 'parseManifest' | 'parseLockfile' | 'parseManifestWithFiles' | 'coverageGaps';

export interface FuzzTarget {
  /** "<ecosystem>.<entry>", e.g. "cargo.parseManifest". */
  id: string;
  ecosystem: string;
  entry: Entry;
  /** Work package that owns the reader this wave; WP-67 for the ones fixed here. */
  owner: string;
  run(path: string, content: string, files: ManifestFiles): unknown;
}

export type ViolationKind = 'crash' | 'slow' | 'path-escape' | 'nondeterministic' | 'invalid-output';

export interface Violation {
  kind: ViolationKind;
  detail: string;
  /** Stable key used to match known out-of-scope findings: "<target>|<kind>|<error name>|<message shape>". */
  signature: string;
}

/** JS built-in error names: a reader that lets one of these escape has not handled its input. */
const BUILTIN_ERRORS: ReadonlySet<string> = new Set(['Error', 'TypeError', 'RangeError', 'ReferenceError', 'SyntaxError', 'EvalError', 'URIError', 'AggregateError', 'InternalError']);

/** An unnamed Error/SyntaxError is one defect per reader (it should be a ManifestParseError), whatever its message. */
const UNNAMED: ReadonlySet<string> = new Set(['Error', 'SyntaxError']);

/** True for a ManifestParseError-like error: an Error subclass with its own name (ManifestParseError, CargoManifestError, ...). */
export function isNamedParseError(e: unknown): e is Error {
  return e instanceof Error && !BUILTIN_ERRORS.has(e.name) && e.name.endsWith('Error');
}

/** Message reduced to its shape: quoted text, numbers and long words removed, so one defect has one signature. */
export function messageShape(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  return (msg.split('\n')[0] ?? '')
    .replace(/(["'`]).*?\1/g, '<q>')
    .replace(/\d+/g, 'N')
    .replace(/\S{40,}/g, '<long>')
    .slice(0, 100);
}

/** Per-file budget: 1.5 s plus 1 ms per kB (a 5 MB input gets 6.5 s). FUZZ_BUDGET_SCALE stretches it on slow machines. */
export function budgetMs(bytes: number): number {
  // Default 3: CI runs every package's tests in parallel (a 1 s case measured 1.9 s there); the defects this catches
  // took 16-184 s, so the margin costs no sensitivity.
  const scale = Number(process.env.FUZZ_BUDGET_SCALE ?? '3') || 3;
  return (1500 + bytes / 1000) * scale;
}

/** True when a requested repo-relative path stays inside the checkout (after normalising "\" and "."/".." segments). */
export function insideCheckout(p: string): boolean {
  if (p === '') return true;
  const n = p.replace(/\\/g, '/');
  if (n.startsWith('/') || /^[A-Za-z]:/.test(n) || n.startsWith('~')) return false;
  const norm = posix.normalize(n);
  return norm !== '..' && !norm.startsWith('../');
}

/** In-memory ManifestFiles that records every request, so property 3 can be asserted. */
export class RecordingFiles implements ManifestFiles {
  readonly requests: string[] = [];
  constructor(private readonly files: ReadonlyMap<string, string>) {}
  read(relPath: string): string | undefined {
    this.requests.push(relPath);
    if (!insideCheckout(relPath)) return undefined;
    return this.files.get(posix.normalize(relPath.replace(/\\/g, '/')));
  }
  listDirs(relDir: string): string[] {
    this.requests.push(relDir);
    if (!insideCheckout(relDir)) return [];
    const prefix = relDir === '' || relDir === '.' ? '' : `${posix.normalize(relDir).replace(/\/$/, '')}/`;
    const out = new Set<string>();
    for (const k of this.files.keys()) {
      if (!k.startsWith(prefix)) continue;
      const rest = k.slice(prefix.length);
      if (rest.includes('/')) out.add(rest.slice(0, rest.indexOf('/')));
    }
    return [...out].sort();
  }
  escapes(): string[] {
    return [...new Set(this.requests.filter((r) => !insideCheckout(r)))].sort();
  }
}

type Outcome = { ok: true; json: string } | { ok: false; error: unknown };

function call(t: FuzzTarget, path: string, content: string, files: RecordingFiles): { outcome: Outcome; ms: number } {
  const t0 = performance.now();
  let outcome: Outcome;
  try {
    const v = t.run(path, content, files);
    outcome = { ok: true, json: JSON.stringify(v) ?? 'undefined' };
    // The serialisation above is the reader's cost too (it may return lazily built structures), so it is timed.
    (outcome as { value?: unknown }).value = v;
  } catch (e) {
    outcome = { ok: false, error: e };
  }
  return { outcome, ms: performance.now() - t0 };
}

function wellFormed(t: FuzzTarget, v: unknown): string | undefined {
  if (!Array.isArray(v)) return `returned ${typeof v}, not an array`;
  for (const d of v as unknown[]) {
    if (t.entry === 'coverageGaps') {
      if (typeof d !== 'string') return 'coverage gap that is not a string';
      continue;
    }
    const x = d as Partial<ManifestDeclaration> | null;
    if (!x || typeof x !== 'object') return 'declaration that is not an object';
    if (typeof x.name !== 'string' || typeof x.constraint !== 'string' || typeof x.direct !== 'boolean' || typeof x.manifestPath !== 'string') {
      return `malformed declaration ${JSON.stringify(x).slice(0, 120)}`;
    }
    if (x.resolved !== undefined && typeof x.resolved !== 'string') return 'non-string resolved';
  }
  return undefined;
}

/** Runs one case and returns the properties it breaks (empty = all hold). */
export function checkCase(t: FuzzTarget, path: string, content: string, siblings: ReadonlyMap<string, string>): Violation[] {
  const out: Violation[] = [];
  const sig = (kind: ViolationKind, rest: string) => `${t.id}|${kind}|${rest}`;
  const files1 = new RecordingFiles(siblings);
  const first = call(t, path, content, files1);
  const bytes = content.length + [...siblings.values()].reduce((n, s) => n + s.length, 0);
  // A starved CI runner (20 packages testing in parallel) can make one call 60x slower than it is (CI 2026-11-29:
  // hex mix.lock 330 ms alone, 19 s in CI). Over budget: re-time up to twice and judge the fastest. A reader that is
  // really slow (the defects were quadratic) is over budget every time.
  let fastest = first.ms;
  for (let retry = 0; retry < 2 && fastest > budgetMs(bytes); retry++) fastest = Math.min(fastest, call(t, path, content, new RecordingFiles(siblings)).ms);
  if (fastest > budgetMs(bytes)) {
    out.push({ kind: 'slow', detail: `${Math.round(fastest)} ms for ${bytes} chars, fastest of 3 (budget ${Math.round(budgetMs(bytes))} ms)`, signature: sig('slow', '') });
  }
  if (!first.outcome.ok && !isNamedParseError(first.outcome.error)) {
    const e = first.outcome.error;
    const name = e instanceof Error ? e.name : typeof e;
    out.push({ kind: 'crash', detail: `${name}: ${(e instanceof Error ? e.message : String(e)).slice(0, 200)}`, signature: sig('crash', UNNAMED.has(name) ? `${name}|unnamed parse error` : `${name}|${messageShape(e)}`) });
  }
  const esc = files1.escapes();
  if (esc.length) out.push({ kind: 'path-escape', detail: `requested ${esc.slice(0, 3).map((p) => JSON.stringify(p.slice(0, 80))).join(', ')}`, signature: sig('path-escape', '') });
  if (first.outcome.ok) {
    const bad = wellFormed(t, (first.outcome as { value?: unknown }).value);
    if (bad) out.push({ kind: 'invalid-output', detail: bad, signature: sig('invalid-output', '') });
  }
  // Determinism: a slow case is not re-run (it would only double the cost of a case that already failed).
  if (!out.some((v) => v.kind === 'slow')) {
    const second = call(t, path, content, new RecordingFiles(siblings));
    const a = first.outcome.ok ? first.outcome.json : `throw ${String((first.outcome.error as Error)?.message)}`;
    const b = second.outcome.ok ? second.outcome.json : `throw ${String((second.outcome.error as Error)?.message)}`;
    if (a !== b) out.push({ kind: 'nondeterministic', detail: 'two runs on the same input differ', signature: sig('nondeterministic', '') });
  }
  return out;
}

/**
 * Delta-debugging style minimiser: removes line blocks, then character blocks, while the case still breaks the
 * property with the same signature. Bounded by `deadlineMs` so a slow reader cannot stall the suite.
 */
export function minimise(t: FuzzTarget, path: string, input: string, siblings: ReadonlyMap<string, string>, signature: string, deadlineMs = 5_000): string {
  const end = performance.now() + deadlineMs;
  const fails = (s: string) => checkCase(t, path, s, siblings).some((v) => v.signature === signature);
  let cur = input;
  for (const unit of ['\n', ''] as const) {
    let parts = unit ? cur.split(unit) : [...cur];
    if (!unit && parts.length > 4096) break;
    for (let chunk = Math.max(1, Math.floor(parts.length / 2)); chunk >= 1; chunk = Math.floor(chunk / 2)) {
      for (let i = 0; i < parts.length && performance.now() < end;) {
        const next = [...parts.slice(0, i), ...parts.slice(i + chunk)];
        if (next.length < parts.length && fails(next.join(unit))) parts = next;
        else i += chunk;
      }
      if (performance.now() >= end) break;
    }
    cur = parts.join(unit);
  }
  return cur;
}
