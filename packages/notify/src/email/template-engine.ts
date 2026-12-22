/**
 * A small, strict Mustache subset for the files in packages/notify/templates:
 *   {{name}}      value (HTML-escaped in html mode)      {{{name}}}  raw value (only for fragments we built)
 *   {{#name}}..{{/name}}  section: repeated for arrays (item scope first), once for truthy values
 *   {{^name}}..{{/name}}  inverted section: rendered when the value is falsy or an empty array
 *   {{.}}         the current array item               dotted names (a.b.c) look into objects
 * A variable that resolves to undefined/null/object throws, so a typo in a template fails the snapshot test
 * instead of sending an email with a hole in it.
 */
import { readFileSync } from 'node:fs';

type Node =
  | { t: 'text'; v: string }
  | { t: 'var'; name: string; raw: boolean }
  | { t: 'section'; name: string; inverted: boolean; children: Node[] };

const TAG = /\{\{(\{)?\s*([#^/]?)\s*([A-Za-z0-9_.-]+|\.)\s*(\})?\}\}/g;

export function parseTemplate(src: string, file = 'template'): Node[] {
  const root: Node[] = [];
  const stack: { name: string; children: Node[] }[] = [{ name: '', children: root }];
  let last = 0;
  for (const m of src.matchAll(TAG)) {
    const [whole, open3, sigil, name, close3] = m as unknown as [string, string | undefined, string, string, string | undefined];
    const top = stack[stack.length - 1]!;
    if (m.index! > last) top.children.push({ t: 'text', v: src.slice(last, m.index) });
    last = m.index! + whole.length;
    if (Boolean(open3) !== Boolean(close3)) throw new Error(`${file}: unbalanced triple braces at ${name}`);
    if (sigil === '#' || sigil === '^') {
      const node: Node = { t: 'section', name, inverted: sigil === '^', children: [] };
      top.children.push(node);
      stack.push({ name, children: node.children });
    } else if (sigil === '/') {
      if (stack.length === 1 || top.name !== name) throw new Error(`${file}: unexpected {{/${name}}}`);
      stack.pop();
    } else {
      top.children.push({ t: 'var', name, raw: Boolean(open3) });
    }
  }
  if (stack.length !== 1) throw new Error(`${file}: unclosed section {{#${stack[stack.length - 1]!.name}}}`);
  if (last < src.length) root.push({ t: 'text', v: src.slice(last) });
  return root;
}

export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

const MISSING = Symbol('missing');

function lookup(scopes: readonly unknown[], name: string): unknown {
  if (name === '.') return scopes[scopes.length - 1];
  const [head, ...rest] = name.split('.');
  for (let i = scopes.length - 1; i >= 0; i--) {
    const s = scopes[i];
    if (s !== null && typeof s === 'object' && Object.prototype.hasOwnProperty.call(s, head!)) {
      let v: unknown = (s as Record<string, unknown>)[head!];
      for (const k of rest) {
        if (v === null || typeof v !== 'object' || !Object.prototype.hasOwnProperty.call(v, k)) return MISSING;
        v = (v as Record<string, unknown>)[k];
      }
      return v;
    }
  }
  return MISSING;
}

function renderNodes(nodes: readonly Node[], scopes: unknown[], mode: 'html' | 'text', file: string): string {
  let out = '';
  for (const n of nodes) {
    if (n.t === 'text') out += n.v;
    else if (n.t === 'var') {
      const v = lookup(scopes, n.name);
      if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') {
        throw new Error(`${file}: {{${n.name}}} is ${v === MISSING ? 'missing' : typeof v}`);
      }
      const s = String(v);
      out += mode === 'html' && !n.raw ? escapeHtml(s) : s;
    } else {
      const v = lookup(scopes, n.name);
      const truthy = Array.isArray(v) ? v.length > 0 : v !== MISSING && Boolean(v);
      if (n.inverted) {
        if (!truthy) out += renderNodes(n.children, scopes, mode, file);
      } else if (Array.isArray(v)) {
        for (const item of v) out += renderNodes(n.children, [...scopes, item], mode, file);
      } else if (truthy) {
        out += renderNodes(n.children, typeof v === 'object' ? [...scopes, v] : scopes, mode, file);
      }
    }
  }
  return out;
}

export function renderTemplate(nodes: readonly Node[], view: object, mode: 'html' | 'text', file = 'template'): string {
  return renderNodes(nodes, [view], mode, file);
}

const TEMPLATE_DIR = new URL('../../templates/', import.meta.url);
const cache = new Map<string, Node[]>();

/** Loads and parses packages/notify/templates/<name> once per process. */
export function loadTemplate(name: string): Node[] {
  let t = cache.get(name);
  if (!t) {
    t = parseTemplate(readFileSync(new URL(name, TEMPLATE_DIR), 'utf8'), name);
    cache.set(name, t);
  }
  return t;
}
