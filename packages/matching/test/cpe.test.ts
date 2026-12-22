import { describe, expect, it } from 'vitest';
import { DefaultCpeMatcher, parseCpe, withVersionIfAny } from '../src/index.js';

const m = new DefaultCpeMatcher();
const HTTPD = 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*';

describe('CpeMatcher (CPE 2.3 name matching)', () => {
  const cases: [string, string, string, boolean][] = [
    ['identical', HTTPD, HTTPD, true],
    ['pattern ANY version', HTTPD, 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', true],
    ['pattern ANY everything', HTTPD, 'cpe:2.3:*:*:*:*:*:*:*:*:*:*:*', true],
    ['different version', HTTPD, 'cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*', false],
    ['different product', HTTPD, 'cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*', false],
    ['different part', HTTPD, 'cpe:2.3:o:apache:http_server:*:*:*:*:*:*:*:*', false],
    ['case-insensitive', 'cpe:2.3:a:Apache:HTTP_Server:2.4.49:*:*:*:*:*:*:*', 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', true],
    ['pattern NA matches NA', 'cpe:2.3:a:acme:widget:1.0:-:*:*:*:*:*:*', 'cpe:2.3:a:acme:widget:1.0:-:*:*:*:*:*:*', true],
    ['pattern NA vs asset value', 'cpe:2.3:a:acme:widget:1.0:sp1:*:*:*:*:*:*', 'cpe:2.3:a:acme:widget:1.0:-:*:*:*:*:*:*', false],
    ['pattern NA vs asset ANY', 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*', 'cpe:2.3:a:acme:widget:1.0:-:*:*:*:*:*:*', false],
    ['pattern ANY vs asset NA', 'cpe:2.3:a:acme:widget:1.0:-:*:*:*:*:*:*', 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*', true],
    ['pattern value vs asset ANY (subset, no match)', 'cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*', false],
    ['pattern value vs asset NA', 'cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*', 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*', false],
    ['trailing * wildcard', HTTPD, 'cpe:2.3:a:apache:http_*:*:*:*:*:*:*:*:*', true],
    ['leading * wildcard', HTTPD, 'cpe:2.3:a:apache:*_server:*:*:*:*:*:*:*:*', true],
    ['? wildcard (one char)', HTTPD, 'cpe:2.3:a:apache:http_server:2.4.4?:*:*:*:*:*:*:*', true],
    ['? wildcard needs exactly one char', HTTPD, 'cpe:2.3:a:apache:http_server:2.4.49?:*:*:*:*:*:*:*', false],
    ['?? wildcard', HTTPD, 'cpe:2.3:a:apache:http_server:2.4.??:*:*:*:*:*:*:*', true],
    ['escaped * is literal', 'cpe:2.3:a:acme:a\\*b:1.0:*:*:*:*:*:*:*', 'cpe:2.3:a:acme:a\\*b:1.0:*:*:*:*:*:*:*', true],
    ['escaped * does not glob', 'cpe:2.3:a:acme:axyzb:1.0:*:*:*:*:*:*:*', 'cpe:2.3:a:acme:a\\*b:1.0:*:*:*:*:*:*:*', false],
    ['escaped colon', 'cpe:2.3:a:acme:foo\\:bar:1.0:*:*:*:*:*:*:*', 'cpe:2.3:a:acme:foo\\:bar:*:*:*:*:*:*:*:*', true],
    ['escaped dot equals plain dot', 'cpe:2.3:a:acme:widget:1\\.0:*:*:*:*:*:*:*', 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*', true],
    ['target_sw', 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:node.js:*:*', 'cpe:2.3:a:acme:widget:*:*:*:*:*:wordpress:*:*', false],
    ['CPE 2.2 URI asset', 'cpe:/a:apache:http_server:2.4.49', 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', true],
    ['CPE 2.2 URI with NA', 'cpe:/a:acme:widget:1.0:-', 'cpe:2.3:a:acme:widget:1.0:-:*:*:*:*:*:*', true],
    // malformed never matches
    ['too few components', 'cpe:2.3:a:apache:http_server:2.4.49', HTTPD, false],
    ['not 2.3', 'cpe:2.2:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', HTTPD, false],
    ['bad part', 'cpe:2.3:x:apache:http_server:2.4.49:*:*:*:*:*:*:*', HTTPD, false],
    ['empty attribute', 'cpe:2.3:a::http_server:2.4.49:*:*:*:*:*:*:*', HTTPD, false],
    ['garbage pattern', HTTPD, 'not a cpe', false],
  ];
  it.each(cases)('%s', (_n, asset, pattern, want) => expect(m.matches(asset, pattern)).toBe(want));

  it('is linear-time on adversarial wildcards', () => {
    const asset = `cpe:2.3:a:acme:${'a'.repeat(2000)}:1.0:*:*:*:*:*:*:*`;
    const pattern = `cpe:2.3:a:acme:${'*a'.repeat(200)}b:*:*:*:*:*:*:*:*`;
    const t = Date.now();
    expect(m.matches(asset, pattern)).toBe(false);
    expect(Date.now() - t).toBeLessThan(500);
  });
});

describe('cpe helpers', () => {
  it('parses attributes', () => {
    const p = parseCpe(HTTPD)!;
    expect(p.vendor).toEqual({ kind: 'value', raw: 'apache' });
    expect(p.update).toEqual({ kind: 'any' });
  });
  it('withVersionIfAny fills ANY versions only (and canonicalizes update, see cpe-canonical.test.ts)', () => {
    expect(withVersionIfAny('cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*', '1.0 beta')).toBe('cpe:2.3:a:acme:widget:1.0\\ beta:*:*:*:*:*:*:*');
    // concrete version kept; update ANY -> NA for a plain release (dogfood nodejs bug 4)
    expect(withVersionIfAny(HTTPD, '9.9')).toBe('cpe:2.3:a:apache:http_server:2.4.49:-:*:*:*:*:*:*');
    expect(withVersionIfAny('cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*', '1.0')).toBe('cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*');
    expect(withVersionIfAny('garbage', '1.0')).toBeNull();
  });
});
