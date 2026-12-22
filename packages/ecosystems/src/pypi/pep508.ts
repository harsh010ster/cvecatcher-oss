/**
 * PEP 503 names, PEP 508 requirement strings and a small PEP 440 comparator.
 * Pure and deterministic; no I/O.
 */
import { cmpStr } from '../npm/upgrade.js';

/** PEP 503 name normalization: "Django_REST.framework" -> "django-rest-framework". */
export function normalizePypiName(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, '-');
}

export interface Pep508Requirement {
  name: string;
  extras: string[];
  /** Version specifier without spaces, e.g. ">=2.25,<3"; "@ <url>" for direct references; "" for any version. */
  specifier: string;
  marker?: string;
}

/** Parse a PEP 508 dependency specification. Returns null for lines that are not requirements. */
export function parsePep508(spec: string): Pep508Requirement | null {
  const m = /^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$/.exec(spec);
  if (!m) return null;
  let rest = m[3] ?? '';
  let marker: string | undefined;
  let specifier: string;
  if (rest.startsWith('@')) {
    // Direct reference: "name @ url ; marker" (the marker must be separated by whitespace).
    const semi = /\s;\s*/.exec(rest);
    if (semi) { marker = rest.slice(semi.index + semi[0].length).trim(); rest = rest.slice(0, semi.index); }
    specifier = `@ ${rest.slice(1).trim()}`;
  } else {
    const semi = rest.indexOf(';');
    if (semi >= 0) { marker = rest.slice(semi + 1).trim(); rest = rest.slice(0, semi); }
    specifier = rest.trim().replace(/^\((.*)\)$/, '$1').replace(/\s+/g, '');
    if (specifier !== '' && !/^(~=|===|==|!=|<=|>=|<|>)/.test(specifier)) return null;
  }
  const extras = (m[2] ?? '').slice(1, -1).split(',').map((e) => e.trim()).filter(Boolean).sort(cmpStr);
  return { name: normalizePypiName(m[1]!), extras, specifier, ...(marker ? { marker } : {}) };
}

/**
 * "==1.2.3" or "===1.2.3" -> "1.2.3". A wildcard ("==1.2.*"), a range or several clauses are not a pin: a range is
 * never turned into an exact version (dogfood home-assistant: range floors exported as versions).
 */
export function pinnedVersion(specifier: string): string | undefined {
  const m = /^===?\s*([^,;*\s]+)$/.exec(specifier.trim());
  return m ? m[1] : undefined;
}

// ---------------------------------------------------------------- PEP 440 (subset)

interface Pep440 {
  epoch: number;
  release: number[];
  /** [kind rank, n]: a=0, b=1, rc=2; absent = final. */
  pre?: [number, number];
  post?: number;
  dev?: number;
  local: string;
}

const PEP440 = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/i;

export function parsePep440(v: string): Pep440 | null {
  const m = PEP440.exec(v.trim());
  if (!m) return null;
  const preKind = m[3]?.toLowerCase();
  const pre: [number, number] | undefined = preKind
    ? [preKind.startsWith('a') ? 0 : preKind.startsWith('b') ? 1 : 2, Number(m[4] || 0)]
    : undefined;
  const post = m[5] !== undefined ? Number(m[5]) : m[6] !== undefined ? Number(m[7] || 0) : undefined;
  return {
    epoch: Number(m[1] ?? 0),
    release: m[2]!.split('.').map(Number),
    ...(pre ? { pre } : {}),
    ...(post !== undefined ? { post } : {}),
    ...(m[8] !== undefined ? { dev: Number(m[9] || 0) } : {}),
    local: (m[10] ?? '').toLowerCase(),
  };
}

function cmpRelease(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d) return Math.sign(d);
  }
  return 0;
}

/** PEP 440 ordering (local versions compare after their public version; segments compared as strings). */
export function comparePep440(x: Pep440, y: Pep440): number {
  if (x.epoch !== y.epoch) return Math.sign(x.epoch - y.epoch);
  const r = cmpRelease(x.release, y.release);
  if (r) return r;
  // dev-only release sorts before pre-releases; a final release after them.
  const preKey = (v: Pep440): [number, number] => (v.pre ? v.pre : v.dev !== undefined && v.post === undefined ? [-1, 0] : [3, 0]);
  const [pa, pb] = [preKey(x), preKey(y)];
  if (pa[0] !== pb[0]) return Math.sign(pa[0] - pb[0]);
  if (pa[1] !== pb[1]) return Math.sign(pa[1] - pb[1]);
  const post = (v: Pep440) => (v.post === undefined ? -1 : v.post);
  if (post(x) !== post(y)) return Math.sign(post(x) - post(y));
  const dev = (v: Pep440) => (v.dev === undefined ? Infinity : v.dev);
  if (dev(x) !== dev(y)) return dev(x) < dev(y) ? -1 : 1;
  return cmpStr(x.local, y.local);
}

function publicOf(v: Pep440): Pep440 {
  return { ...v, local: '' };
}

/**
 * Does `version` satisfy a PEP 440 specifier set (",")-joined? Returns null when either side cannot be parsed
 * (callers must then treat the answer as unknown, never as "yes").
 */
export function satisfiesPep440(version: string, specifier: string): boolean | null {
  const v = parsePep440(version);
  if (!v) return null;
  const clauses = specifier.split(',').map((c) => c.trim()).filter(Boolean);
  for (const c of clauses) {
    const m = /^(~=|===|==|!=|<=|>=|<|>)\s*(.+)$/.exec(c);
    if (!m) return null;
    const op = m[1]!;
    const target = m[2]!.trim();
    if (op === '===') { if (target.toLowerCase() !== version.trim().toLowerCase()) return false; continue; }
    if ((op === '==' || op === '!=') && target.endsWith('.*')) {
      const t = parsePep440(target.slice(0, -2));
      if (!t) return null;
      const prefix = v.epoch === t.epoch && t.release.every((n, i) => (v.release[i] ?? 0) === n);
      if (prefix !== (op === '==')) return false;
      continue;
    }
    const t = parsePep440(target);
    if (!t) return null;
    // Without a local label in the specifier, the candidate's local label is ignored.
    const cand = t.local ? v : publicOf(v);
    const d = comparePep440(cand, t);
    switch (op) {
      case '==': if (d !== 0) return false; break;
      case '!=': if (d === 0) return false; break;
      case '<=': if (d > 0) return false; break;
      case '>=': if (d < 0) return false; break;
      case '<': if (d >= 0) return false; break;
      case '>': if (d <= 0) return false; break;
      case '~=': {
        if (t.release.length < 2 || d < 0) return false;
        const prefix = t.release.slice(0, -1);
        if (cmpRelease(v.release.slice(0, prefix.length), prefix) !== 0 || v.epoch !== t.epoch) return false;
        break;
      }
    }
  }
  return true;
}
