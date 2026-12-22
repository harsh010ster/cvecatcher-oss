import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory, AffectedRange, RangeEvent } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LODASH } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  CRAN_USER_AGENT, CranAdapter, CranManifestError, cranPackagePath, isCranManifest, parseCrandbDoc, parseDcf,
  parseDependencyField, parseDescription, parsePackratLock, parseRenvJson, parseRenvLock, parseRenvLockfile,
  readDescription, readRenvLock, remotePackageName,
} from '../../src/cran/index.js';
import { RegistryResponseError } from '../../src/maven/index.js';
// The real CRAN scheme (WP-50 owns both files). Imported by path: @cvecatcher/ecosystems does not depend on
// @cvecatcher/matching, and the shared package.json is not in this work package's paths.
import { CranVersionScheme } from '../../../matching/src/schemes/cran.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const NOW = '2026-11-28T00:00:00Z';
const DB = 'https://crandb.r-pkg.org';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
const scheme = new CranVersionScheme();

/** Real crandb documents (2026-11-28), trimmed to versions / timeline / Depends: R (no maintainer data). */
const CRANDB: Recordings = Object.fromEntries([
  ...['gh', 'commonmark', 'jsonlite', 'widgetframe', 'readxl', 'png', 'igraph', 'plotly'].map((p) => [`GET ${DB}/${p}/all`, { body: fx(`crandb-${p}.json`) }]),
  [`GET ${DB}/no.such.pkgxyz/all`, { status: 404, body: '{"error":"not_found","reason":"document not found"}' }],
  [`GET ${DB}/boom/all`, { status: 503, body: '' }],
]);
const adapter = (rec: Recordings = CRANDB, rVersion?: string) => new CranAdapter({ http: new RecordedHttpClient(rec), scheme, ...(rVersion ? { rVersion } : {}) });

// The RSEC records the dogfood acceptance hits (OSV CRAN dump, 2026-11-28), as the OSV mapper would map them.
const cranAdv = (id: string, pkg: string, events: RangeEvent[]): Advisory => ({
  ...ADV_LODASH, id, aliases: [], kev: undefined, epss: undefined, cvss: [],
  affected: [{ ecosystem: 'cran', packageName: pkg, ranges: [{ type: 'ECOSYSTEM', events }], origin: id }],
});
const GH = cranAdv('RSEC-2025-0', 'gh', [{ introduced: '1.1.0' }, { fixed: '1.5.0' }]);
const CM6 = cranAdv('RSEC-2023-6', 'commonmark', [{ introduced: '0.2' }, { fixed: '1.8' }]);
const CM7 = cranAdv('RSEC-2023-7', 'commonmark', [{ introduced: '0.2' }, { fixed: '1.8' }]);
const CM8 = cranAdv('RSEC-2023-8', 'commonmark', [{ introduced: '0.2' }, { fixed: '1.9.2' }]);
const JSONLITE = cranAdv('RSEC-2023-3', 'jsonlite', [{ introduced: '0.9.12' }, { fixed: '1.8.8' }]);
const IGRAPH = cranAdv('RSEC-2023-4', 'igraph', [{ introduced: '0.7.1' }, { fixed: '1.2.2-2' }]);
const PNG = cranAdv('RSEC-2026-1', 'png', [{ introduced: '0.1-3' }, { fixed: '0.1-9' }]);
const PLOTLY = cranAdv('RSEC-2025-1', 'plotly', [{ introduced: '2.0.2' }, { fixed: '4.12.0' }]);
const READXL_2 = cranAdv('RSEC-2023-2', 'readxl', [{ introduced: '1.4.1' }, { fixed: '1.4.2' }]);
const WIDGETFRAME = cranAdv('RSEC-2026-0', 'widgetframe', [{ introduced: '0.1.0' }]);
const ALL = [GH, CM6, CM7, CM8, JSONLITE, IGRAPH, PNG, PLOTLY, READXL_2, WIDGETFRAME];

ecosystemAdapterConformance('cran (recorded crandb: gh)', () => adapter(), {
  packageName: 'gh', vulnerable: '1.4.1', expectedFix: '1.5.0', advisory: GH,
});
ecosystemAdapterConformance('cran (recorded crandb: png, dash versions)', () => adapter(), {
  packageName: 'png', vulnerable: '0.1-7', expectedFix: '0.1-9', advisory: PNG,
});

// ---------------------------------------------------------------- acceptance (dogfood r-renv: 9/9)
describe('dogfood acceptance: cran-cookbook 4/4 and datamations 5/5 (osv-scanner 2.7.1 --no-ignore)', () => {
  const match = (path: string, content: string) => {
    const out: string[] = [];
    for (const d of adapter().parseManifest(path, content)) {
      for (const adv of ALL) {
        const hit = adv.affected.some((r: AffectedRange) => r.packageName === d.name && scheme.isAffected(d.resolved!, r));
        if (hit) out.push(`${path} ${d.name}@${d.resolved} ${adv.id}`);
      }
    }
    return out;
  };
  it('finds exactly the 9 ground-truth findings and nothing else', () => {
    const found = [
      ...match('renv.lock', fx('cookbook.renv.lock')),
      ...match('website/renv.lock', fx('cookbook-website.renv.lock')),
      ...match('renv.lock', fx('datamations.renv.lock')).map((f) => `datamations/${f}`),
    ].sort();
    expect(found).toEqual([
      'datamations/renv.lock commonmark@1.7 RSEC-2023-6',
      'datamations/renv.lock commonmark@1.7 RSEC-2023-7',
      'datamations/renv.lock commonmark@1.7 RSEC-2023-8',
      'datamations/renv.lock gh@1.3.0 RSEC-2025-0',
      'datamations/renv.lock jsonlite@1.7.2 RSEC-2023-3',
      'renv.lock commonmark@1.9.1 RSEC-2023-8',
      'renv.lock gh@1.4.1 RSEC-2025-0',
      'website/renv.lock commonmark@1.9.1 RSEC-2023-8',
      'website/renv.lock gh@1.4.1 RSEC-2025-0',
    ]);
  });
  it('inventories 96 + 96 + 143 CRAN packages (the 2 GitHub remotes are not CRAN versions)', () => {
    expect(parseRenvLock('renv.lock', fx('cookbook.renv.lock'))).toHaveLength(96);
    expect(parseRenvLock('website/renv.lock', fx('cookbook-website.renv.lock'))).toHaveLength(96);
    expect(parseRenvLock('renv.lock', fx('datamations.renv.lock'))).toHaveLength(143);
  });
});

// ---------------------------------------------------------------- renv.lock
describe('parseManifest: renv.lock', () => {
  it('declares every CRAN entry exactly, sorted by name, with case-sensitive names', () => {
    const decls = parseRenvLock('renv.lock', fx('cookbook.renv.lock'));
    expect(decls.slice(0, 3).map((d) => `${d.name}@${d.resolved}`)).toEqual(['R6@2.5.1', 'Rcpp@1.0.13', 'askpass@1.2.0']);
    expect(decls.every((d) => d.constraint === `== ${d.resolved}` && d.manifestPath === 'renv.lock')).toBe(true);
    expect(decls.find((d) => d.name === 'jsonlite')?.resolved).toBe('1.8.9');
    expect(parseRenvLock('website/renv.lock', fx('cookbook-website.renv.lock')).find((d) => d.name === 'jsonlite')?.resolved).toBe('1.8.8');
  });
  it('renv >= 1.0 without DESCRIPTION: only the Requirements graph roots are direct (devtools, renv)', () => {
    const direct = parseRenvLock('renv.lock', fx('cookbook.renv.lock')).filter((d) => d.direct).map((d) => d.name);
    expect(direct).toEqual(['devtools', 'renv']);
  });
  it('renv 0.x without a graph and without DESCRIPTION: every entry is direct', () => {
    const decls = parseRenvLock('renv.lock', fx('datamations.renv.lock'));
    expect(decls.every((d) => d.direct)).toBe(true);
    expect(decls.find((d) => d.name === 'MASS')?.resolved).toBe('7.3-54');
  });
  it('skips GitHub entries (datamations itself, purrr 0.3.4.9000) and base packages', () => {
    const names = parseRenvLock('renv.lock', fx('datamations.renv.lock')).map((d) => d.name);
    expect(names).not.toContain('datamations');
    expect(names).not.toContain('purrr');
    const lock = readRenvLock('renv.lock', fx('datamations.renv.lock'));
    expect(lock.rVersion).toBe('4.1.0');
    expect(lock.packages.filter((p) => p.kind !== 'cran').map((p) => `${p.name}@${p.version}:${p.source}`)).toEqual([
      'datamations@0.0.0.9009:GitHub', 'purrr@0.3.4.9000:GitHub',
    ]);
  });
  it('classifies sources: P3M/RSPM repositories are CRAN, r-universe and Bioconductor are not', () => {
    const lock = JSON.stringify({
      R: { Version: '4.4.1', Repositories: [
        { Name: 'P3M', URL: 'https://p3m.dev/cran/latest' }, { Name: 'ropensci', URL: 'https://ropensci.r-universe.dev' },
        { Name: 'BioCsoft', URL: 'https://bioconductor.org/packages/3.19/bioc' },
      ] },
      Packages: {
        a1: { Package: 'a1', Version: '1.0', Source: 'Repository', Repository: 'P3M' },
        b2: { Package: 'b2', Version: '1.0', Source: 'Repository', Repository: 'ropensci' },
        c3: { Package: 'c3', Version: '1.0', Source: 'Bioconductor' },
        d4: { Package: 'd4', Version: '1.0', Source: 'Repository', Repository: 'BioCsoft' },
        e5: { Package: 'e5', Version: '1.0-2', Source: 'Repository', Repository: 'RSPM' },
        f6: { Package: 'f6', Version: '0.1', Source: 'Local' },
        g7: { Package: 'g7', Version: '0.1', RemoteType: 'gitlab' },
        utils: { Package: 'utils', Version: '4.4.1', Source: 'Repository', Repository: 'CRAN' },
      },
    });
    expect(readRenvLock('renv.lock', lock).packages.map((p) => `${p.name}:${p.kind}`)).toEqual([
      'a1:cran', 'b2:remote', 'c3:bioconductor', 'd4:bioconductor', 'e5:cran', 'f6:remote', 'g7:remote', 'utils:cran',
    ]);
    expect(parseRenvLock('renv.lock', lock).map((d) => d.name)).toEqual(['a1', 'e5']);
    expect(parseRenvLock('renv.lock', lock, { includeRemote: true }).map((d) => `${d.name}${d.nonRegistry ? '*' : ''}`)).toEqual(['a1', 'b2*', 'e5', 'f6*', 'g7*']);
  });
  it('reads bare NA as null (tidyverse/datascience-box: "OS_type": NA) and reports broken JSON with a line', () => {
    const withNa = '{\n "R": {"Version": "4.0.2"},\n "Packages": {\n  "xfun": {"Package": "xfun", "Version": "0.16", "Source": "Repository", "Repository": "CRAN", "OS_type": NA},\n  "NAtools": {"Package": "NAtools", "Version": "1.0", "Source": "Repository", "Repository": "CRAN", "Note": "NA in a string"}\n }\n}\n';
    expect(parseRenvLock('renv.lock', withNa).map((d) => `${d.name}@${d.resolved}`)).toEqual(['NAtools@1.0', 'xfun@0.16']);
    expect(parseRenvJson('x', '{"a": NA, "b": [NA,NA], "c": "NA", "NAME": 1}')).toEqual({ a: null, b: [null, null], c: 'NA', NAME: 1 });
    expect(() => parseRenvLock('sub/renv.lock', '{\n "Packages": {\n  "x": {,}\n }\n}')).toThrow(CranManifestError);
    expect(() => parseRenvLock('sub/renv.lock', '{\n "Packages": {\n  "x": {,}\n }\n}')).toThrow(/sub\/renv\.lock: invalid JSON \(line 3\)/);
    expect(() => parseRenvLock('renv.lock', '[]')).toThrow(CranManifestError);
    expect(parseRenvLock('renv.lock', '{"R": {"Version": "4.4.0"}}')).toEqual([]);
  });
  it('is deterministic regardless of key order', () => {
    const a = JSON.parse(fx('cookbook.renv.lock')) as { Packages: Record<string, unknown> };
    const reversed = JSON.stringify({ ...a, Packages: Object.fromEntries(Object.entries(a.Packages).reverse()) });
    expect(JSON.stringify(parseRenvLock('renv.lock', reversed))).toBe(JSON.stringify(parseRenvLock('renv.lock', fx('cookbook.renv.lock'))));
  });
});

describe('parseLockfile: renv.lock with a sibling DESCRIPTION (datamations)', () => {
  const files = (desc?: string) => ({ read: (p: string) => (p === 'DESCRIPTION' && desc !== undefined ? desc : undefined), listDirs: () => [] });
  const decls = parseRenvLockfile('renv.lock', fx('datamations.renv.lock'), files(fx('datamations.DESCRIPTION')));
  const by = (n: string) => decls.find((d) => d.name === n);
  it('DESCRIPTION decides directness: jsonlite direct, commonmark and gh transitive', () => {
    expect(by('jsonlite')).toMatchObject({ direct: true, resolved: '1.7.2', scope: 'runtime' });
    expect(by('commonmark')?.direct).toBe(false);
    expect(by('gh')?.direct).toBe(false);
    expect(decls.filter((d) => d.direct).map((d) => d.name)).toEqual([
      'dplyr', 'forcats', 'gganimate', 'ggplot2', 'glue', 'golem', 'htmlwidgets', 'jsonlite', 'knitr', 'magick', 'magrittr',
      'palmerpenguins', 'purrr', 'reactable', 'rlang', 'rmarkdown', 'scales', 'shiny', 'shinyAce', 'shinyWidgets',
      'shinydashboard', 'shinyjs', 'stringr', 'styler', 'testthat', 'tibble', 'tidyselect', 'vegawidget',
    ]);
  });
  it('the project itself is excluded; purrr from GitHub is kept as nonRegistry (unresolved)', () => {
    expect(by('datamations')).toBeUndefined();
    expect(by('purrr')).toMatchObject({ resolved: '0.3.4.9000', nonRegistry: true, direct: true });
    expect(decls).toHaveLength(144);
  });
  it('Suggests are development; renv 0.x has no graph, so transitive scope stays unknown', () => {
    expect(by('testthat')?.scope).toBe('development');
    expect(by('knitr')?.scope).toBe('development');
    expect(by('commonmark')?.scope).toBeUndefined();
  });
  it('with a renv >= 1.0 graph, scope propagates from the DESCRIPTION roots (runtime wins)', () => {
    const lock = JSON.stringify({ R: { Version: '4.4.0' }, Packages: {
      app: { Package: 'app', Version: '0.1.0', Source: 'GitHub', RemoteType: 'github' },
      shiny: { Package: 'shiny', Version: '1.9.1', Source: 'Repository', Repository: 'CRAN', Requirements: ['commonmark', 'jsonlite', 'methods'] },
      devtools: { Package: 'devtools', Version: '2.4.5', Source: 'Repository', Repository: 'CRAN', Requirements: ['usethis'] },
      usethis: { Package: 'usethis', Version: '3.0.0', Source: 'Repository', Repository: 'CRAN', Requirements: ['gh', 'jsonlite'] },
      gh: { Package: 'gh', Version: '1.4.1', Source: 'Repository', Repository: 'CRAN', Requirements: ['jsonlite'] },
      jsonlite: { Package: 'jsonlite', Version: '1.8.9', Source: 'Repository', Repository: 'CRAN', Requirements: ['methods'] },
      commonmark: { Package: 'commonmark', Version: '1.9.1', Source: 'Repository', Repository: 'CRAN' },
      orphan: { Package: 'orphan', Version: '1.0', Source: 'Repository', Repository: 'CRAN' },
    } });
    const desc = 'Package: app\nVersion: 0.1.0\nImports: shiny (>= 1.7)\nSuggests: devtools\n';
    const out = parseRenvLockfile('renv.lock', lock, files(desc));
    expect(out.map((d) => `${d.name}:${d.direct ? 'direct' : 'transitive'}:${d.scope ?? '-'}`)).toEqual([
      'commonmark:transitive:runtime', 'devtools:direct:development', 'gh:transitive:development', 'jsonlite:transitive:runtime',
      'orphan:transitive:-', 'shiny:direct:runtime', 'usethis:transitive:development',
    ]);
  });
  it('without a DESCRIPTION it falls back to the lock alone (and keeps remotes as nonRegistry)', () => {
    const out = parseRenvLockfile('renv.lock', fx('datamations.renv.lock'), files());
    expect(out).toHaveLength(145);
    expect(out.filter((d) => d.nonRegistry).map((d) => d.name)).toEqual(['datamations', 'purrr']);
    expect(parseRenvLockfile('sub/renv.lock', fx('cookbook.renv.lock')).filter((d) => d.direct).map((d) => d.name)).toEqual(['devtools', 'renv']);
  });
  it('goes through the adapter', () => {
    expect(adapter().parseLockfile('renv.lock', fx('datamations.renv.lock'), files(fx('datamations.DESCRIPTION')))).toEqual(decls);
    expect([...adapter().lockfileNames]).toEqual(['renv.lock']);
  });
});

// ---------------------------------------------------------------- DESCRIPTION
describe('parseManifest: DESCRIPTION', () => {
  it('reads Depends/Imports/LinkingTo/Suggests with continuation lines and constraints; R and base packages are not deps', () => {
    const d = readDescription(fx('datamations.DESCRIPTION'));
    expect(d.package).toBe('datamations');
    expect(d.version).toBe('0.0.0.9009');
    expect(d.rConstraint).toBe('>= 2.10');
    expect(d.remotes).toEqual(['purrr']);
    expect(d.dependencies).toHaveLength(28);
    expect(d.dependencies.find((x) => x.name === 'purrr')).toEqual({ name: 'purrr', constraint: '>= 0.3.4.9000', scope: 'runtime', fields: ['Imports'] });
    expect(d.dependencies.find((x) => x.name === 'testthat')).toEqual({ name: 'testthat', constraint: '>= 2.1.0', scope: 'development', fields: ['Suggests'] });
    expect(d.dependencies.find((x) => x.name === 'jsonlite')?.constraint).toBe('*');
  });
  it('fills resolved from the renv.lock; Remotes packages are nonRegistry', () => {
    const decls = adapter().parseManifest('DESCRIPTION', fx('datamations.DESCRIPTION'), { path: 'renv.lock', content: fx('datamations.renv.lock') });
    const by = Object.fromEntries(decls.map((d) => [d.name, d]));
    expect(by.jsonlite).toMatchObject({ resolved: '1.7.2', constraint: '*', direct: true, manifestPath: 'DESCRIPTION' });
    expect(by.purrr).toMatchObject({ constraint: '>= 0.3.4.9000', nonRegistry: true });
    expect(by.purrr!.resolved).toBeUndefined();
    expect(by.testthat).toMatchObject({ resolved: '3.0.4', scope: 'development' });
    expect(decls.every((d) => d.direct)).toBe(true);
    // The DESCRIPTION constraints hold for the locked versions.
    for (const d of decls.filter((x) => x.resolved)) expect(scheme.satisfies(d.resolved!, d.constraint), d.name).toBe(true);
  });
  it('merges a package listed twice (Imports + LinkingTo), strongest scope, both requirements', () => {
    const d = readDescription('Package: x\nVersion: 1.0\nLinkingTo: Rcpp (>= 1.0.0)\nImports: Rcpp (< 2.0), methods, stats\nSuggests: Rcpp, testthat\nEnhances: data.table\n');
    expect(d.dependencies).toEqual([
      { name: 'Rcpp', constraint: '< 2.0, >= 1.0.0', scope: 'runtime', fields: ['Imports', 'LinkingTo', 'Suggests'] },
      { name: 'data.table', constraint: '*', scope: 'optional', fields: ['Enhances'] },
      { name: 'testthat', constraint: '*', scope: 'development', fields: ['Suggests'] },
    ]);
    expect(scheme.satisfies('1.0.13', d.dependencies[0]!.constraint)).toBe(true);
    expect(scheme.satisfies('2.0', d.dependencies[0]!.constraint)).toBe(false);
  });
  it('a DESCRIPTION without Package (not an R package, e.g. Debian-style) declares nothing', () => {
    expect(parseDescription('debian/DESCRIPTION', 'Source: foo\nDepends: libc6 (>= 2.17)\n')).toEqual([]);
  });
  it('parseDcf / parseDependencyField / remotePackageName edge cases', () => {
    expect(parseDcf('﻿Package: a1\nImports: x,\n  y (>=1.0)\n\nPackage: other\n')).toEqual({ Package: 'a1', Imports: 'x,\ny (>=1.0)' });
    expect(parseDependencyField('x,\ny (>=1.0), z(<= 2), , bad name, R.utils (>= 2.10.1)')).toEqual([
      { name: 'x' }, { name: 'y', requirement: '>= 1.0' }, { name: 'z', requirement: '<= 2' }, { name: 'R.utils', requirement: '>= 2.10.1' },
    ]);
    expect(['tidyverse/purrr', 'github::r-lib/gh@v1.4.1', 'r-lib/actions/sub/pkgA', 'mypkg=user/repo', 'gitlab::grp/proj#12',
      'url::https://cran.r-project.org/src/contrib/Archive/png/png_0.1-7.tar.gz', 'bioc::release/BiocGenerics', 'nonsense']
      .map(remotePackageName)).toEqual(['purrr', 'gh', 'pkgA', 'mypkg', 'proj', 'png', 'BiocGenerics', undefined]);
  });
});

describe('parseManifest: packrat/packrat.lock (legacy) and dispatch', () => {
  const lock = [
    'PackratFormat: 1.4', 'PackratVersion: 0.5.0', 'RVersion: 3.6.3', 'Repos: CRAN=https://cran.rstudio.com/', '',
    'Package: jsonlite', 'Source: CRAN', 'Version: 1.6', '',
    'Package: httr', 'Source: CRAN', 'Version: 1.4.1', 'Requires: jsonlite, curl', '',
    'Package: curl', 'Source: CRAN', 'Version: 4.3', '',
    'Package: devpkg', 'Source: github', 'Version: 0.0.0.9000', 'GithubRepo: devpkg', '',
    'Package: packrat', 'Source: CRAN', 'Version: 0.5.0', '',
  ].join('\n');
  it('declares CRAN entries; direct = not required by another entry', () => {
    expect(parsePackratLock('packrat/packrat.lock', lock).map((d) => `${d.name}@${d.resolved}${d.direct ? ' direct' : ''}`)).toEqual([
      'curl@4.3', 'httr@1.4.1 direct', 'jsonlite@1.6', 'packrat@0.5.0 direct',
    ]);
    expect(() => parsePackratLock('packrat/packrat.lock', 'Package: x\nVersion: 1.0\n')).toThrow(CranManifestError);
  });
  it('the adapter dispatches by file name and rejects others', () => {
    const a = adapter();
    expect(a.parseManifest('app/packrat/packrat.lock', lock)).toHaveLength(4);
    expect(a.parseManifest('sub/renv.lock', fx('cookbook.renv.lock'))).toEqual(parseRenvLock('sub/renv.lock', fx('cookbook.renv.lock')));
    expect(() => a.parseManifest('renv.lock.bak', '')).toThrow(/unsupported manifest/);
    expect(['renv.lock', 'x/renv.lock', 'DESCRIPTION', 'pkg/DESCRIPTION', 'packrat/packrat.lock', 'renv/activate.R', 'packrat.lock']
      .map(isCranManifest)).toEqual([true, true, true, true, true, false, false]);
  });
});

// ---------------------------------------------------------------- registry
describe('CranAdapter.listVersions (recorded crandb)', () => {
  it('lists every version (current and archived) in R order with publish times', async () => {
    const http = new RecordedHttpClient(CRANDB);
    const versions = await new CranAdapter({ http, scheme }).listVersions('gh');
    expect(versions.map((v) => v.version)).toEqual(['1.0.1', '1.1.0', '1.2.0', '1.2.1', '1.3.0', '1.3.1', '1.4.0', '1.4.1', '1.5.0', '1.6.0', '1.6.1']);
    expect(versions[8]).toEqual({ version: '1.5.0', publishedAt: '2025-05-26T12:10:02+00:00' });
    expect(versions.some((v) => v.yanked)).toBe(false);
    expect(http.requests).toEqual([`GET ${DB}/gh/all`]);
  });
  it('orders mixed separators by R rules (igraph 1.2.2 < 1.2.4.1 < 1.2.10; png 0.1-0 .. 0.1-9)', async () => {
    const ig = (await adapter().listVersions('igraph')).map((v) => v.version);
    expect(ig).toHaveLength(84);
    expect(ig.indexOf('0.5.5-4')).toBeLessThan(ig.indexOf('0.6'));
    expect(ig.indexOf('0.6-3')).toBeLessThan(ig.indexOf('0.6.4'));
    expect(ig.slice(ig.indexOf('1.2.4'), ig.indexOf('1.2.4') + 4)).toEqual(['1.2.4', '1.2.4.1', '1.2.4.2', '1.2.5']);
    expect((await adapter().listVersions('png')).map((v) => v.version)).toEqual(['0.1-0', '0.1-1', '0.1-2', '0.1-3', '0.1-4', '0.1-5', '0.1-6', '0.1-7', '0.1-8', '0.1-9']);
  });
  it('reads the R requirement of every release', async () => {
    const rel = await adapter().releases('readxl');
    expect(rel.find((r) => r.version === '1.6.0')?.rRequirement).toBe('>= 4.2');
    expect(rel.find((r) => r.version === '1.5.0.1')?.rRequirement).toBe('>= 4.1');
    expect(parseCrandbDoc({ versions: { '1.0': { Depends: 'R (>=3.5.0), methods' }, '1.1': { Depends: { R: '*' } }, bad: {} } }, scheme))
      .toEqual([{ version: '1.0', rRequirement: '>= 3.5.0' }, { version: '1.1' }, { version: 'bad' }]);
  });
  it('sends a generic User-Agent and no credentials', async () => {
    const seen: Record<string, string>[] = [];
    const http = { request: async (r: { headers?: Record<string, string> }) => { seen.push(r.headers ?? {}); return { status: 200, headers: {}, body: new TextEncoder().encode('{}') }; } };
    expect(await new CranAdapter({ http, scheme }).listVersions('jsonlite')).toEqual([]);
    expect(seen).toEqual([{ 'user-agent': CRAN_USER_AGENT, accept: 'application/json' }]);
  });
  it('returns [] for unknown packages; throws RegistryResponseError on server errors and non-JSON', async () => {
    const a = adapter({ ...CRANDB, [`GET ${DB}/html/all`]: { body: '<html>' } });
    expect(await a.listVersions('no.such.pkgxyz')).toEqual([]);
    await expect(a.listVersions('boom')).rejects.toBeInstanceOf(RegistryResponseError);
    await expect(a.listVersions('html')).rejects.toBeInstanceOf(RegistryResponseError);
  });
  it('rejects names that are not R package names (no path traversal), honours crandbUrl', async () => {
    for (const n of ['', '../etc', 'a/b', 'a b', '1ab', 'a', 'ab.', 'a_b', 'é']) expect(() => cranPackagePath(n), n).toThrow();
    expect(cranPackagePath('R.utils')).toBe('R.utils');
    const http = new RecordedHttpClient({ 'GET https://mirror.internal/crandb/R6/all': { body: '{"timeline":{"2.5.1":"2021-08-19T14:00:05+00:00"}}' } });
    const a = new CranAdapter({ http, scheme, crandbUrl: 'https://mirror.internal/crandb/' });
    expect(await a.listVersions('R6')).toEqual([{ version: '2.5.1', publishedAt: '2021-08-19T14:00:05+00:00' }]);
    expect(await a.releaseNotes('R6', '2.5.0', '2.5.1')).toBe('');
  });
});

describe('CranAdapter.minimalSafeUpgrade', () => {
  const base = { otherAdvisories: [] as Advisory[], now: NOW };
  it('dogfood fixes: gh 1.4.1 -> 1.5.0, commonmark 1.7 -> 1.9.2 (minor), jsonlite 1.7.2 -> 1.8.8', async () => {
    const a = adapter();
    expect(await a.minimalSafeUpgrade({ ...base, packageName: 'gh', currentVersion: '1.4.1', advisory: GH }))
      .toMatchObject({ targetVersion: '1.5.0', bump: 'minor', remainingAdvisories: [], withinConstraint: true, foundAt: NOW });
    const cm = await a.minimalSafeUpgrade({ ...base, packageName: 'commonmark', currentVersion: '1.7', advisory: CM6, otherAdvisories: [CM7, CM8] });
    expect(cm).toMatchObject({ targetVersion: '1.9.2', bump: 'minor', remainingAdvisories: [] });
    expect(cm!.fixedVersions.slice(0, 4)).toEqual(['1.8.0', '1.8.1', '1.9.0', '1.9.1']);
    expect(await a.minimalSafeUpgrade({ ...base, packageName: 'jsonlite', currentVersion: '1.7.2', advisory: JSONLITE }))
      .toMatchObject({ targetVersion: '1.8.8', bump: 'minor' });
  });
  it('a fixed bound that is not a release (igraph 1.2.2-2) leads to the next release in R order', async () => {
    expect(await adapter().minimalSafeUpgrade({ ...base, packageName: 'igraph', currentVersion: '1.2.2', advisory: IGRAPH }))
      .toMatchObject({ targetVersion: '1.2.3', bump: 'patch' });
  });
  it('respects a DESCRIPTION requirement when a fix inside it exists', async () => {
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'commonmark', currentVersion: '1.7', constraint: '>= 1.9.4', advisory: CM8 });
    expect(fix).toMatchObject({ targetVersion: '1.9.4', withinConstraint: true });
    const outside = await adapter().minimalSafeUpgrade({ ...base, packageName: 'commonmark', currentVersion: '1.7', constraint: '< 1.9', advisory: CM8 });
    expect(outside).toMatchObject({ targetVersion: '1.9.2', withinConstraint: false });
  });
  it('R-version-limited: releases that need a newer R than the lock are not candidates', async () => {
    // plotly 4.12.0 needs R >= 3.5.0; readxl 1.6.0 needs R >= 4.2.
    expect(await adapter(CRANDB, '3.4.4').minimalSafeUpgrade({ ...base, packageName: 'plotly', currentVersion: '4.10.4', advisory: PLOTLY })).toBeNull();
    expect(await adapter(CRANDB, '3.4.4').minimalSafeUpgrade({ ...base, packageName: 'plotly', currentVersion: '4.10.4', advisory: PLOTLY, rVersion: '4.4.0' }))
      .toMatchObject({ targetVersion: '4.12.0' });
    const later = cranAdv('X-1', 'readxl', [{ introduced: '1.4.1' }, { fixed: '1.6.0' }]);
    expect(await adapter(CRANDB, '4.1.0').minimalSafeUpgrade({ ...base, packageName: 'readxl', currentVersion: '1.4.1', advisory: later })).toBeNull();
    expect(await adapter(CRANDB, '4.2.0').minimalSafeUpgrade({ ...base, packageName: 'readxl', currentVersion: '1.4.1', advisory: later })).toMatchObject({ targetVersion: '1.6.0' });
    // gh 1.5.0 needs R >= 4.1: cran-cookbook (R 4.4.0) and datamations (R 4.1.0) can both take it.
    expect(await adapter(CRANDB, '4.1.0').minimalSafeUpgrade({ ...base, packageName: 'gh', currentVersion: '1.3.0', advisory: GH })).toMatchObject({ targetVersion: '1.5.0' });
    expect(await adapter(CRANDB, '4.0.5').minimalSafeUpgrade({ ...base, packageName: 'gh', currentVersion: '1.3.0', advisory: GH })).toBeNull();
  });
  it('prefers a version without remaining advisories', async () => {
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'readxl', currentVersion: '1.4.0', advisory: cranAdv('X-2', 'readxl', [{ introduced: '0' }, { fixed: '1.4.1' }]), otherAdvisories: [READXL_2] });
    expect(fix).toMatchObject({ targetVersion: '1.4.2', remainingAdvisories: [] });
  });
  it('returns null when no fix is published (widgetframe, archived from CRAN) or the package is unknown', async () => {
    expect(await adapter().minimalSafeUpgrade({ ...base, packageName: 'widgetframe', currentVersion: '0.3.1', advisory: WIDGETFRAME })).toBeNull();
    expect(await adapter().minimalSafeUpgrade({ ...base, packageName: 'no.such.pkgxyz', currentVersion: '1.0', advisory: GH })).toBeNull();
  });
  it('ignores ranges of other ecosystems and packages', async () => {
    const adv: Advisory = { ...GH, affected: [...GH.affected, { ecosystem: 'npm', packageName: 'gh', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }, { ecosystem: 'cran', packageName: 'ghql', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }] };
    expect((await adapter().minimalSafeUpgrade({ ...base, packageName: 'gh', currentVersion: '1.4.1', advisory: adv }))?.targetVersion).toBe('1.5.0');
  });
});
