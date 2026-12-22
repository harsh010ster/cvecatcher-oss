/**
 * Vendored JavaScript library copies. Banners are the real first lines of files found in the golden corpus
 * repositories (healthchecks static/js, WebGoat static/js/libs, woocommerce legacy/js, datamations htmlwidgets);
 * `fixtures/wp118/moment.min.js` is the unmodified npm build of moment 2.29.4 (MIT), which has no banner at all.
 */
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { identifyJsLibrary, jsRuleForPath, scanVendoredJavaScript, vendoredJsAssets } from '../src/vendored/javascript.js';

const FILLER = `\n${'!function(e){"use strict";var t=e.document;return t}(this);\n'.repeat(400)}`; // > 16 KiB of minified-looking code
const MOMENT = readFile(new URL('./fixtures/wp118/moment.min.js', import.meta.url), 'utf8');

const BANNERS: Record<string, string> = {
  'static/js/jquery-3.6.0.min.js': '/*! jQuery v3.6.0 | (c) OpenJS Foundation and other contributors | jquery.org/license */',
  'static/js/libs/jquery-1.10.2.min.js': '/*! jQuery v1.10.2 | (c) 2005, 2013 jQuery Foundation, Inc. | jquery.org/license\n//@ sourceMappingURL=jquery-1.10.2.min.map\n*/',
  'static/js/bootstrap.min.js': '/*!\n * Bootstrap v3.1.1 (http://getbootstrap.com)\n * Copyright 2011-2014 Twitter, Inc.\n */',
  'static/js/libs/jquery-ui-1.10.4.js': "var jQuery = require('jqueryvuln');\n\n/*! jQuery UI - v1.10.3 - 2013-05-03\n* http://jqueryui.com\n*/",
  'legacy/js/select2/select2.js': '/*!\n * Select2 4.0.3\n * https://select2.github.io\n */',
  'inst/htmlwidgets/d3/d3.js': '// https://d3js.org v6.7.0 Copyright 2021 Mike Bostock',
  'static/js/purify.min.js': '/*! @license DOMPurify | (c) Cure53 and other contributors | Released under the Apache license 2.0 and Mozilla Public License 2.0 | github.com/cure53/DOMPurify/blob/2.2.2/LICENSE */',
  'static/js/underscore-1.8.3.js': '//     Underscore.js 1.8.3\n//     http://underscorejs.org',
};

describe('identifyJsLibrary', () => {
  it('banner gives package and version', () => {
    const got = Object.entries(BANNERS).map(([p, b]) => identifyJsLibrary(p, b + FILLER)?.library).map((l) => `${l?.npm}@${l?.version}:${l?.evidence}`);
    expect(got).toEqual([
      'jquery@3.6.0:banner', 'jquery@1.10.2:banner', 'bootstrap@3.1.1:banner', 'jquery-ui@1.10.3:banner',
      'select2@4.0.3:banner', 'd3@6.7.0:banner', 'dompurify@2.2.2:banner', 'underscore@1.8.3:banner',
    ]);
  });

  it('the banner wins over the file name (WebGoat jquery-ui-1.10.4.js is really 1.10.3)', () => {
    expect(identifyJsLibrary('static/js/libs/jquery-ui-1.10.4.js', BANNERS['static/js/libs/jquery-ui-1.10.4.js']! + FILLER)?.library?.version).toBe('1.10.3');
  });

  it('minified moment has no banner: identified by content hash, unmodified', async () => {
    const r = identifyJsLibrary('static/js/moment.min.js', await MOMENT);
    expect(r?.library).toEqual({ path: 'static/js/moment.min.js', npm: 'moment', version: '2.29.4', evidence: 'hash', unmodified: true });
  });

  it('a modified moment build is still identified by its version assignment', async () => {
    const r = identifyJsLibrary('static/js/moment.min.js', `/* patched */\n${await MOMENT}`);
    expect(r?.library).toMatchObject({ npm: 'moment', version: '2.29.4', evidence: 'body', unmodified: false });
  });

  it('a version in the file name counts only for a library-sized or minified file', () => {
    expect(identifyJsLibrary('js/jquery-2.1.4.min.js', `!function(){}${FILLER}`)?.library).toMatchObject({ version: '2.1.4', evidence: 'file-name' });
    expect(identifyJsLibrary('js/jquery-2.1.4.js', '// tiny shim')).toBeUndefined();
  });

  it('look-alikes are not libraries', () => {
    for (const p of ['vendor/flot/jquery.flot.js', 'js/libs/jquery.form.js', 'plugins/bootstrap-slider/js/bootstrap-slider.js', 'static/js/bootstrap-native.min.js', 'src/chart/stories/chart.story.js', 'eslint/react-testing-library.js', 'js/moment-utils.js']) {
      expect(jsRuleForPath(p), p).toBeUndefined();
    }
    // Laravel's resources/js/bootstrap.js: Bootstrap's name, the app's own small file.
    expect(identifyJsLibrary('resources/js/bootstrap.js', "window._ = require('lodash');\nwindow.axios = require('axios');\n")).toBeUndefined();
    // lodash 4's banner mentions "Underscore.js 1.8.3": never taken as lodash's version.
    expect(identifyJsLibrary('js/lodash.min.js', `/** @license Lodash lodash.com/license | Underscore.js 1.8.3 underscorejs.org/LICENSE */${FILLER}`)?.library).toBeUndefined();
  });

  it('a library-looking copy without any version is named, not guessed', () => {
    expect(identifyJsLibrary('static/js/jquery.min.js', `/* Zepto v1.2.0 */${FILLER}`)).toEqual({ unidentified: { path: 'static/js/jquery.min.js', label: 'jQuery' } });
  });
});

describe('scanVendoredJavaScript', () => {
  const dirs: string[] = [];
  afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

  it('walks the checkout (vendor/ included, node_modules not), emits npm assets and gaps, sorted', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-vjs-'));
    dirs.push(root);
    const put = async (p: string, c: string) => { await mkdir(dirname(join(root, p)), { recursive: true }); await writeFile(join(root, p), c); };
    await put('public/vendor/jquery-3.6.0.min.js', BANNERS['static/js/jquery-3.6.0.min.js']! + FILLER);
    await put('static/js/moment.min.js', await MOMENT);
    await put('static/js/jquery.min.js', `/* unknown */${FILLER}`);
    await put('node_modules/jquery/dist/jquery.min.js', BANNERS['static/js/jquery-3.6.0.min.js']! + FILLER);
    await put('src/app.js', 'console.log(1)');
    const r = await scanVendoredJavaScript(root);
    expect(r.libraries.map((l) => `${l.path} ${l.npm}@${l.version}`)).toEqual(['public/vendor/jquery-3.6.0.min.js jquery@3.6.0', 'static/js/moment.min.js moment@2.29.4']);
    const { assets, gaps } = vendoredJsAssets(r, { tenantId: T, targetId: 't' });
    expect(assets.map((a) => a.purl).sort()).toEqual(['pkg:npm/jquery@3.6.0', 'pkg:npm/moment@2.29.4']);
    expect(assets.every((a) => a.ecosystem === 'npm' && a.location.direct)).toBe(true);
    expect(gaps).toEqual(['vendored: static/js/jquery.min.js looks like a copy of jQuery, but its version could not be identified (no banner, unknown build)']);
  });
});
