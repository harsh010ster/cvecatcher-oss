import { mkdir, mkdtemp, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ADV_LODASH, ADV_LOG4J, ADV_REQUESTS, sampleAsset } from '@cvecatcher/contracts/fakes';
import {
  InMemoryCheckoutReader, NodeCheckoutReader, buildSnippetBundle, importPattern, symbolTerms, vulnerableSymbolsFor,
} from '../../src/reachability/index.js';

const lodash = sampleAsset('lodash', '4.17.20');

describe('importPattern', () => {
  it.each([
    ['npm', 'lodash', `const _ = require('lodash');`, true],
    ['npm', 'lodash', `import template from "lodash/template";`, true],
    ['npm', 'lodash', `import x from 'lodash-es';`, false],
    ['pypi', 'requests', `import requests`, true],
    ['pypi', 'requests', `from requests.adapters import HTTPAdapter`, true],
    ['pypi', 'requests', `import requests_toolbelt`, false],
    ['maven', 'org.apache.logging.log4j:log4j-core', `import org.apache.logging.log4j.LogManager;`, true],
    ['go', 'golang.org/x/net', `\t"golang.org/x/net/http2"`, true],
    ['cargo', 'serde-json', `use serde_json::Value;`, true],
    ['rubygems', 'nokogiri', `require 'nokogiri'`, true],
    ['nuget', 'Newtonsoft.Json', `using Newtonsoft.Json;`, true],
  ] as const)('%s %s: %s -> %s', (eco, name, line, expected) => {
    expect(importPattern(eco, name).test(line)).toBe(expected);
  });
});

describe('symbols', () => {
  it('expands qualified symbols and picks ranges for the asset', () => {
    expect(symbolTerms(['JndiLookup.lookup', 'template'])).toEqual(['JndiLookup', 'JndiLookup.lookup', 'lookup', 'template']);
    expect(vulnerableSymbolsFor(ADV_LODASH, lodash)).toEqual(['template']);
    expect(vulnerableSymbolsFor(ADV_REQUESTS, sampleAsset('requests', '2.30.0', 'pypi'))).toEqual([]);
  });
});

describe('buildSnippetBundle', () => {
  it('selects importing/symbol files, ranks them, and skips vendored and non-source files', async () => {
    const reader = new InMemoryCheckoutReader({
      'src/render.ts': `import _ from 'lodash';\nexport const r = (s: string) => _.template(s)();`,
      'src/util.ts': `import _ from 'lodash';\nexport const pick = _.pick;`,
      'src/other.ts': `// mentions template only\nconst template = 1;`,
      'test/render.test.ts': `import _ from 'lodash';\n_.template('x');`,
      'src/clean.ts': `export const x = 1;`,
      'node_modules/lodash/template.js': `module.exports = function template() {}`,
      'README.md': `uses lodash template`,
    });
    const b = await buildSnippetBundle({ reader, checkoutPath: '/co', advisory: ADV_LODASH, asset: lodash });
    expect(b.files.map((f) => f.path)).toEqual(['src/render.ts', 'test/render.test.ts', 'src/util.ts', 'src/other.ts']);
    expect(b.files[0]).toEqual({ path: 'src/render.ts', startLine: 1, content: `import _ from 'lodash';\nexport const r = (s: string) => _.template(s)();` });
    expect(b.notes.join('\n')).toContain('CVE-2021-23337');
    expect(b.notes.join('\n')).toContain('vulnerable symbols: template');
  });

  it('caps at 5 files and 20 KB, with excerpts around the hits', async () => {
    const files: Record<string, string> = {};
    const filler = Array.from({ length: 2000 }, (_, i) => `const v${i} = ${i}; // padding line`).join('\n');
    for (let i = 0; i < 8; i++) files[`src/f${i}.js`] = `${filler}\nconst _ = require('lodash');\n_.template(x);\n${filler}`;
    const b = await buildSnippetBundle({ reader: new InMemoryCheckoutReader(files), checkoutPath: '/co', advisory: ADV_LODASH, asset: lodash });
    expect(b.files).toHaveLength(5);
    // hits on (0-based) lines 2000-2001, 8 lines of context before -> 1-based start line 1993
    expect(b.files[0]!.startLine).toBe(1993);
    expect(b.files[0]!.content.split('\n')).toHaveLength(8 + 2 + 8);
    expect(b.files[0]!.content).toContain(`require('lodash')`);

    const dense: Record<string, string> = {};
    const hits = Array.from({ length: 2000 }, (_, i) => `_.template('line ${i} with some text')`).join('\n');
    for (let i = 0; i < 8; i++) dense[`src/d${i}.js`] = `const _ = require('lodash');\n${hits}`;
    const d = await buildSnippetBundle({ reader: new InMemoryCheckoutReader(dense), checkoutPath: '/co', advisory: ADV_LODASH, asset: lodash });
    expect(d.files).toHaveLength(5);
    const bytes = d.files.reduce((n, f) => n + new TextEncoder().encode(f.content).length, 0);
    expect(bytes).toBeLessThanOrEqual(20_000);
    expect(bytes).toBeGreaterThan(19_000);
  });

  it('is deterministic', async () => {
    const reader = new InMemoryCheckoutReader({ 'b.ts': `import 'lodash';`, 'a.ts': `import 'lodash';` });
    const a = await buildSnippetBundle({ reader, checkoutPath: '/', advisory: ADV_LODASH, asset: lodash });
    const b = await buildSnippetBundle({ reader, checkoutPath: '/', advisory: ADV_LODASH, asset: lodash });
    expect(a).toEqual(b);
    expect(a.files.map((f) => f.path)).toEqual(['a.ts', 'b.ts']);
  });

  it('works on a real checkout directory without following symlinks', async () => {
    const root = await mkdtemp(join(tmpdir(), 'co-'));
    const outside = await mkdtemp(join(tmpdir(), 'outside-'));
    await writeFile(join(outside, 'Secret.java'), 'import org.apache.logging.log4j.LogManager;');
    await mkdir(join(root, 'src', 'main'), { recursive: true });
    await mkdir(join(root, 'target'), { recursive: true });
    await writeFile(join(root, 'src', 'main', 'App.java'), 'import org.apache.logging.log4j.LogManager;\nclass App { void f() { log.info(user); } }');
    await writeFile(join(root, 'target', 'Gen.java'), 'import org.apache.logging.log4j.LogManager;');
    await writeFile(join(root, 'src', 'bin.java'), Buffer.from([0x69, 0x6d, 0, 0x70]));
    await symlink(outside, join(root, 'src', 'linked'));
    const asset = sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven');
    const b = await buildSnippetBundle({ reader: new NodeCheckoutReader(), checkoutPath: root, advisory: ADV_LOG4J, asset });
    expect(b.files.map((f) => f.path)).toEqual(['src/main/App.java']);
    expect(await new NodeCheckoutReader().readText(root, '../outside/Secret.java')).toBeNull();
  });
});
