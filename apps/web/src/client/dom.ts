/**
 * Tiny hyperscript helper over the real DOM. Text is always inserted as text nodes (never innerHTML), so API data
 * cannot inject markup.
 */
export type Child = Node | string | number | null | undefined | false | readonly Child[];
type AttrValue = string | number | boolean | null | undefined;
export type Attrs = { [k: string]: AttrValue | ((ev: Event) => void) };

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs?: Attrs | null, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (typeof v === 'function') {
        el.addEventListener(k.slice(2).toLowerCase(), v as EventListener);
      } else if (v === true) {
        el.setAttribute(k, '');
      } else if (v !== false && v !== null && v !== undefined) {
        el.setAttribute(k, String(v));
      }
    }
  }
  append(el, children);
  return el;
}

export function append(parent: Node, children: readonly Child[]): void {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) append(parent, c);
    else if (c instanceof Node) parent.appendChild(c);
    else parent.appendChild(document.createTextNode(String(c)));
  }
}

/** Decorative inline SVG (aria-hidden). Paths are static strings from this file, never API data. */
export type IconName =
  | 'lock' | 'sun' | 'moon' | 'auto' | 'close' | 'external'
  // WP-127 sidebar
  | 'dashboard' | 'report' | 'repos' | 'connections' | 'members' | 'bell' | 'flag' | 'insights' | 'menu' | 'collapse' | 'expand' | 'sign-out' | 'check'
  // WP-140 short menu
  | 'settings'
  // the Findings page
  | 'list';

export function icon(name: IconName): SVGSVGElement {
  const paths: Record<IconName, string> = {
    lock: 'M6 10V7a6 6 0 1 1 12 0v3h1a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V11a1 1 0 0 1 1-1h1Zm2 0h8V7a4 4 0 1 0-8 0v3Z',
    sun: 'M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10ZM11 1h2v3h-2zM11 20h2v3h-2zM1 11h3v2H1zM20 11h3v2h-3z',
    moon: 'M20 15.5A8.5 8.5 0 0 1 8.5 4a8.5 8.5 0 1 0 11.5 11.5Z',
    auto: 'M12 2a10 10 0 1 0 0 20V2Z',
    close: 'M6.4 5 12 10.6 17.6 5 19 6.4 13.4 12 19 17.6 17.6 19 12 13.4 6.4 19 5 17.6 10.6 12 5 6.4Z',
    external: 'M14 3h7v7h-2V6.4l-8.3 8.3-1.4-1.4L17.6 5H14V3ZM5 5h6v2H5v12h12v-6h2v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Z',
    dashboard: 'M3 3h8v10H3V3Zm2 2v6h4V5H5Zm8-2h8v6h-8V3Zm2 2v2h4V5h-4ZM13 11h8v10h-8V11Zm2 2v6h4v-6h-4ZM3 15h8v6H3v-6Zm2 2v2h4v-2H5Z',
    report: 'M6 2h9l5 5v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2Zm0 2v16h12V8h-4V4H6Zm2 8h8v2H8v-2Zm0 4h8v2H8v-2Z',
    repos: 'M6 2h13v16H7a1 1 0 0 0 0 2h12v2H7a3 3 0 0 1-3-3V4a2 2 0 0 1 2-2Zm0 2v12.2c.3-.1.6-.2 1-.2h10V4H6Zm3 2h6v2H9V6Z',
    connections: 'M10.6 13.4a1 1 0 0 1 0-1.4l3.5-3.5a3 3 0 1 1 4.2 4.2l-2.1 2.1-1.4-1.4 2.1-2.1a1 1 0 1 0-1.4-1.4L12 13.4a1 1 0 0 1-1.4 0ZM13.4 10.6a1 1 0 0 1 0 1.4l-3.5 3.5a3 3 0 1 1-4.2-4.2l2.1-2.1 1.4 1.4-2.1 2.1a1 1 0 1 0 1.4 1.4l3.5-3.5a1 1 0 0 1 1.4 0Z',
    members: 'M9 4a4 4 0 1 1 0 8 4 4 0 0 1 0-8Zm0 2a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm7.5 0a3.5 3.5 0 0 1 0 7v-2a1.5 1.5 0 0 0 0-3V6ZM2 20c0-3.3 3.1-6 7-6s7 2.7 7 6h-2c0-2.1-2.2-4-5-4s-5 1.9-5 4H2Zm15.5-5.8c2.6.6 4.5 2.6 4.5 5.8h-2c0-2-1.1-3.4-2.9-3.9l.4-1.9Z',
    // A simple gear: a ring with six teeth (WP-140 Settings).
    settings: 'M10.3 2h3.4l.5 2.6 1.6.9 2.5-.9 1.7 2.9-2 1.8v1.4l2 1.8-1.7 2.9-2.5-.9-1.6.9-.5 2.6h-3.4l-.5-2.6-1.6-.9-2.5.9-1.7-2.9 2-1.8v-1.4l-2-1.8 1.7-2.9 2.5.9 1.6-.9.5-2.6ZM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z',
    bell: 'M12 2a6 6 0 0 1 6 6v4.6l2 3V18H4v-2.4l2-3V8a6 6 0 0 1 6-6Zm0 2a4 4 0 0 0-4 4v5.2L6.4 16h11.2L16 13.2V8a4 4 0 0 0-4-4Zm-2 15h4a2 2 0 0 1-4 0Z',
    flag: 'M5 2h2v1h12l-2 5 2 5H7v9H5V2Zm2 3v6h9l-1.2-3L16 5H7Z',
    insights: 'M3 3h2v16h16v2H3V3Zm4 10h2v4H7v-4Zm4-4h2v8h-2V9Zm4 2h2v6h-2v-6Zm4-5h2v11h-2V6Z',
    menu: 'M3 5h18v2H3V5Zm0 6h18v2H3v-2Zm0 6h18v2H3v-2Z',
    collapse: 'M4 3h16a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Zm1 2v14h4V5H5Zm6 0v14h8V5h-8Zm5.4 3.4L13.8 12l2.6 2.6-1.4 1.4-4-4 4-4 1.4 1.4Z',
    expand: 'M4 3h16a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Zm1 2v14h4V5H5Zm6 0v14h8V5h-8Zm1.6 3.4L14 7l4 4-4 4-1.4-1.4 2.6-2.6-2.6-2.6Z',
    'sign-out': 'M4 3h9v2H5v14h8v2H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Zm12.6 4.4L21.2 12l-4.6 4.6-1.4-1.4 2.2-2.2H9v-2h8.4l-2.2-2.2 1.4-1.4Z',
    list: 'M4 5h2v2H4V5Zm4 0h12v2H8V5Zm-4 6h2v2H4v-2Zm4 0h12v2H8v-2Zm-4 6h2v2H4v-2Zm4 0h12v2H8v-2Z',
    check: 'M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4L9 16.2Z',
  };
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '16');
  svg.setAttribute('height', '16');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  svg.setAttribute('class', 'icon');
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', paths[name]);
  path.setAttribute('fill', 'currentColor');
  svg.appendChild(path);
  return svg;
}

/**
 * The drawing on empty screens: a shield with a tick over a few "repository" lines. Decorative (aria-hidden), drawn
 * from static shapes in this file (no image request, no API data).
 */
export function emptyArt(): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg';
  const el = (tag: string, attrs: Record<string, string>) => {
    const n = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  };
  const svg = el('svg', { viewBox: '0 0 152 120', width: '152', height: '120', class: 'empty-art', 'aria-hidden': 'true', focusable: 'false', fill: 'none' }) as SVGSVGElement;
  const line = (y: number, w: number) => [el('rect', { x: '14', y: String(y), width: '124', height: '22', rx: '6', fill: '#101b17', stroke: '#25352e' }), el('circle', { cx: '27', cy: String(y + 11), r: '3.5', fill: '#3c5148' }), el('rect', { x: '38', y: String(y + 8), width: String(w), height: '6', rx: '3', fill: '#25352e' })];
  svg.append(
    ...line(14, 46),
    ...line(44, 64),
    ...line(74, 38),
    el('path', { d: 'M104 34 132 44v22c0 17-11.5 29-28 35-16.5-6-28-18-28-35V44l28-10Z', fill: '#0a1210', stroke: '#e3c36f', 'stroke-width': '2.5', 'stroke-linejoin': 'round' }),
    el('path', { d: 'm92 68 9 9 16-18', stroke: '#e3c36f', 'stroke-width': '3.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }),
  );
  return svg;
}

let idSeq = 0;
/** Unique ids for label/aria wiring. */
export const uid = (prefix: string): string => `${prefix}-${++idSeq}`;

/** replaceChildren that accepts the same children as h() (null/false skipped, arrays flattened). */
export function fill(el: Node & ParentNode, ...children: Child[]): void {
  el.replaceChildren();
  append(el, children);
}
