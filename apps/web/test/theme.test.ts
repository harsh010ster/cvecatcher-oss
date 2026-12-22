/**
 * The app's look (src/client/theme.css, appended last in the bundle): its colours keep WCAG AA on every surface it
 * uses, it stays one dark theme, it asks for nothing outside the app (CSP: self only), and motion is opt-in.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { LAYOUT_CSS_PATH, THEME_CSS_PATH } from '../src/build.js';

const base = readFileSync(join(process.cwd(), 'static', 'styles.css'), 'utf8');
const layout = readFileSync(LAYOUT_CSS_PATH, 'utf8');
const theme = readFileSync(THEME_CSS_PATH, 'utf8');

function luminance(hex: string): number {
  const v = hex.replace('#', '');
  const [r, g, b] = [0, 2, 4].map((i) => parseInt(v.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: string, b: string): number {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p) as [number, number];
  return (x + 0.05) / (y + 0.05);
}
const tokens = (css: string) => Object.fromEntries([...css.slice(css.indexOf(':root'), css.indexOf('}', css.indexOf(':root'))).matchAll(/--([a-z0-9-]+):\s*(#[0-9a-f]{6})\b/gi)].map((m) => [m[1]!, m[2]!]));
// The theme's tokens win over the base ones (same :root, later in the bundle).
const t: Record<string, string> = { ...tokens(base), ...tokens(theme) };

describe('theme', () => {
  it('text colours meet AA (4.5:1) on every surface the theme uses', () => {
    const surfaces = ['bg', 'sidebar', 'surface', 'surface-2'];
    for (const fg of ['text', 'text-2', 'muted', 'accent', 'ok', 'critical', 'danger']) {
      for (const bg of surfaces) {
        expect(t[fg], `token --${fg}`).toBeDefined();
        expect(t[bg], `token --${bg}`).toBeDefined();
        expect(contrast(t[fg]!, t[bg]!), `${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
      }
    }
    expect(contrast(t['accent-fg']!, t['accent']!), 'primary button').toBeGreaterThanOrEqual(4.5);
  });

  it('field borders and the focus ring meet 3:1 against the page', () => {
    for (const bg of ['bg', 'surface']) {
      expect(contrast(t['field-line']!, t[bg]!), `field border on ${bg}`).toBeGreaterThanOrEqual(3);
      expect(contrast(t['focus']!, t[bg]!), `focus ring on ${bg}`).toBeGreaterThanOrEqual(3);
    }
    expect(theme).toMatch(/:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--focus\)/);
  });

  it('stays one dark theme and loads nothing from outside the app', () => {
    expect(theme).not.toContain('prefers-color-scheme');
    expect(theme).not.toMatch(/url\(|@import|https?:/);
    // The only font file is the self-hosted one.
    expect([...layout.matchAll(/url\('([^']+)'\)/g)].map((m) => m[1])).toEqual(['/assets/fonts/sora-latin-wght-normal.woff2', '/assets/fonts/sora-latin-wght-normal.woff2']);
  });

  it('adds no animation or transition outside a reduced-motion check', () => {
    expect(theme).not.toMatch(/\b(animation|transition)\s*:/);
  });

  it('keeps buttons at least 44px tall on touch screens', () => {
    expect(theme).toMatch(/@media \(pointer: coarse\)\s*\{[^}]*\.button[^}]*min-height:\s*2\.75rem/);
  });
});
