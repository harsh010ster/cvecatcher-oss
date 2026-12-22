/**
 * Minimal, dependency-free XML element parser for pom.xml and maven-metadata.xml.
 * Handles prolog, comments, CDATA, processing instructions, DOCTYPE, attributes, self-closing tags and
 * the five predefined entities plus numeric character references. Namespaces are kept as written
 * in the tag name; `local()` strips a prefix. Not a validating parser: it is tolerant by design.
 */
export interface XmlElement {
  name: string;
  attrs: Record<string, string>;
  children: XmlElement[];
  text: string;
}

export class XmlParseError extends Error {
  constructor(msg: string, readonly offset: number) {
    super(`${msg} at offset ${offset}`);
    this.name = 'XmlParseError';
  }
}

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (m, e: string) => {
    if (e.startsWith('#x')) return String.fromCodePoint(parseInt(e.slice(2), 16));
    if (e.startsWith('#')) return String.fromCodePoint(parseInt(e.slice(1), 10));
    return ENTITIES[e] ?? m;
  });
}

export function parseXml(src: string): XmlElement {
  const root: XmlElement = { name: '#document', attrs: {}, children: [], text: '' };
  const stack: XmlElement[] = [root];
  let i = 0;
  const top = () => stack[stack.length - 1]!;
  while (i < src.length) {
    const lt = src.indexOf('<', i);
    if (lt < 0) { top().text += decodeEntities(src.slice(i)); break; }
    if (lt > i) top().text += decodeEntities(src.slice(i, lt));
    if (src.startsWith('<!--', lt)) {
      const end = src.indexOf('-->', lt + 4);
      if (end < 0) throw new XmlParseError('unterminated comment', lt);
      i = end + 3;
    } else if (src.startsWith('<![CDATA[', lt)) {
      const end = src.indexOf(']]>', lt + 9);
      if (end < 0) throw new XmlParseError('unterminated CDATA', lt);
      top().text += src.slice(lt + 9, end);
      i = end + 3;
    } else if (src.startsWith('<?', lt)) {
      const end = src.indexOf('?>', lt + 2);
      if (end < 0) throw new XmlParseError('unterminated processing instruction', lt);
      i = end + 2;
    } else if (src.startsWith('<!', lt)) {
      // DOCTYPE (optionally with an internal subset in [...])
      let depth = 0, j = lt + 2;
      for (; j < src.length; j++) {
        const ch = src[j];
        if (ch === '[') depth++;
        else if (ch === ']') depth--;
        else if (ch === '>' && depth <= 0) break;
      }
      i = j + 1;
    } else if (src[lt + 1] === '/') {
      const end = src.indexOf('>', lt);
      if (end < 0) throw new XmlParseError('unterminated end tag', lt);
      const name = src.slice(lt + 2, end).trim();
      if (stack.length <= 1 || top().name !== name) throw new XmlParseError(`unexpected </${name}>`, lt);
      stack.pop();
      i = end + 1;
    } else {
      // start tag; scan to '>' honouring quoted attribute values
      let j = lt + 1, quote: string | null = null;
      for (; j < src.length; j++) {
        const ch = src[j];
        if (quote) { if (ch === quote) quote = null; }
        else if (ch === '"' || ch === "'") quote = ch;
        else if (ch === '>') break;
      }
      if (j >= src.length) throw new XmlParseError('unterminated start tag', lt);
      let inner = src.slice(lt + 1, j);
      const selfClosing = inner.endsWith('/');
      if (selfClosing) inner = inner.slice(0, -1);
      const nm = /^([^\s/>]+)/.exec(inner);
      if (!nm) throw new XmlParseError('missing tag name', lt);
      const el: XmlElement = { name: nm[1]!, attrs: {}, children: [], text: '' };
      const attrRe = /([^\s=]+)\s*=\s*("([^"]*)"|'([^']*)')/g;
      let am: RegExpExecArray | null;
      const rest = inner.slice(nm[1]!.length);
      while ((am = attrRe.exec(rest))) el.attrs[am[1]!] = decodeEntities(am[3] ?? am[4] ?? '');
      top().children.push(el);
      if (!selfClosing) stack.push(el);
      i = j + 1;
    }
  }
  if (stack.length > 1) throw new XmlParseError(`unclosed <${top().name}>`, src.length);
  return root;
}

export function local(name: string): string {
  const c = name.indexOf(':');
  return c < 0 ? name : name.slice(c + 1);
}

/** First child element with the given local name. */
export function child(el: XmlElement | undefined, name: string): XmlElement | undefined {
  return el?.children.find((c) => local(c.name) === name);
}

/** All child elements with the given local name. */
export function children(el: XmlElement | undefined, name: string): XmlElement[] {
  return el ? el.children.filter((c) => local(c.name) === name) : [];
}

/** Follow a path of local names; returns the trimmed text of the final element or undefined. */
export function textAt(el: XmlElement | undefined, ...path: string[]): string | undefined {
  let cur = el;
  for (const p of path) cur = child(cur, p);
  if (!cur) return undefined;
  const t = cur.text.trim();
  return t === '' ? undefined : t;
}
