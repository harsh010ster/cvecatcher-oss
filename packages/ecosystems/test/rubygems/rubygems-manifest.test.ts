import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { RubyGemsVersionScheme } from '../../../matching/src/schemes/rubygems.js';
import {
  GemfileLockParseError, RubyGemsAdapter, isDevelopmentOnly, isGemfile, isGemfileLock, parseGemfile, parseGemfileLock, parseRubyGemsManifest,
} from '../../src/rubygems/index.js';

const fx = (f: string) => readFileSync(fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url)), 'utf8');
const LOCK = fx('Gemfile.lock');
const GEMFILE = fx('Gemfile');

describe('parseGemfileLock', () => {
  const lock = parseGemfileLock(LOCK);

  // Expected values match Bundler::LockfileParser (bundler 4.0.18) on the same fixture.
  it('reads GEM, GIT and PATH specs, stripping platform suffixes', () => {
    expect(lock.gems.map((g) => [g.name, g.version, g.platforms.join('|'), g.source])).toEqual([
      ['actionpack', '6.1.4.1', 'ruby', 'rubygems'],
      ['hkdf', '0.3.0', 'ruby', 'rubygems'],
      ['jwt', '2.3.0', 'ruby', 'rubygems'],
      ['local_tool', '0.1.0', 'ruby', 'path'],
      ['mini_portile2', '2.8.0', 'ruby', 'rubygems'],
      ['nokogiri', '1.13.4', 'arm64-darwin|ruby|x86_64-linux-gnu', 'rubygems'],
      ['pg', '1.3.5', 'ruby', 'rubygems'],
      ['racc', '1.6.0', 'java|ruby', 'rubygems'],
      ['rack', '2.2.3', 'ruby', 'rubygems'],
      ['rack-test', '1.1.0', 'ruby', 'rubygems'],
      ['rspec-core', '3.11.0.pre.1', 'ruby', 'rubygems'],
      ['sidekiq', '6.4.1', 'ruby', 'rubygems'],
      ['webpush', '1.1.0', 'ruby', 'git'],
    ]);
  });

  it('keeps section metadata and per-spec dependency requirements', () => {
    const webpush = lock.gems.find((g) => g.name === 'webpush')!;
    expect(webpush).toMatchObject({ remote: 'https://github.com/example/webpush.git', revision: '9631ac63045cfabddacc69fc06e919b4c13eb913' });
    expect(lock.gems.find((g) => g.name === 'actionpack')!.dependencies).toEqual({ rack: '~> 2.0, >= 2.0.9', 'rack-test': '>= 0.6.3' });
    expect(lock.gems.find((g) => g.name === 'local_tool')!.remote).toBe('vendor/gems/local_tool');
    expect(lock.platforms).toEqual(['arm64-darwin', 'ruby', 'x86_64-linux-gnu']);
    expect(lock.bundledWith).toBe('4.1.1');
    expect(lock.rubyVersion).toBe('ruby 3.3.6p108');
  });

  it('reads DEPENDENCIES with requirements and source pins (!), ignoring CHECKSUMS', () => {
    expect(lock.dependencies).toEqual([
      { name: 'actionpack', requirement: '~> 6.1.4', pinnedToSource: false },
      { name: 'local_tool', requirement: '', pinnedToSource: true },
      { name: 'nokogiri', requirement: '~> 1.13, >= 1.13.4', pinnedToSource: false },
      { name: 'pg', requirement: '~> 1.3', pinnedToSource: false },
      { name: 'rspec-core', requirement: '', pinnedToSource: false },
      { name: 'sidekiq', requirement: '~> 6.4', pinnedToSource: false },
      { name: 'tzinfo-data', requirement: '', pinnedToSource: false },
      { name: 'webpush', requirement: '', pinnedToSource: true },
    ]);
  });

  it('accepts CRLF and a BOM, and rejects malformed spec lines', () => {
    expect(parseGemfileLock(`﻿${LOCK.replace(/\n/g, '\r\n')}`).gems).toHaveLength(13);
    expect(() => parseGemfileLock('GEM\n  remote: https://rubygems.org/\n  specs:\n    rack\n', 'x/Gemfile.lock')).toThrow(GemfileLockParseError);
  });

  it('is deterministic regardless of section order', () => {
    const sections = LOCK.split(/\n(?=[A-Z])/);
    const shuffled = [...sections].reverse().join('\n');
    expect(parseGemfileLock(shuffled)).toEqual(lock);
  });
});

describe('parseRubyGemsManifest (Gemfile.lock)', () => {
  const decls = parseRubyGemsManifest('app/Gemfile.lock', LOCK);
  const by = (n: string) => decls.filter((d) => d.name === n);

  it('emits one declaration per gem version; DEPENDENCIES are direct with their requirement', () => {
    expect(by('nokogiri')).toEqual([{ name: 'nokogiri', constraint: '~> 1.13, >= 1.13.4', resolved: '1.13.4', direct: true, manifestPath: 'app/Gemfile.lock' }]);
    expect(by('rspec-core')).toEqual([{ name: 'rspec-core', constraint: '>= 0', resolved: '3.11.0.pre.1', direct: true, manifestPath: 'app/Gemfile.lock' }]);
    expect(by('rack')).toEqual([{ name: 'rack', constraint: '= 2.2.3', resolved: '2.2.3', direct: false, manifestPath: 'app/Gemfile.lock' }]);
  });

  it('never gives git/path gems a registry version', () => {
    expect(by('webpush')).toEqual([{ name: 'webpush', constraint: 'git:https://github.com/example/webpush.git#9631ac63045cfabddacc69fc06e919b4c13eb913', direct: true, manifestPath: 'app/Gemfile.lock' }]);
    expect(by('local_tool')).toEqual([{ name: 'local_tool', constraint: 'path:vendor/gems/local_tool', direct: true, manifestPath: 'app/Gemfile.lock' }]);
  });

  it('lists a direct dependency that is not locked for any platform as unresolved', () => {
    expect(by('tzinfo-data')).toEqual([{ name: 'tzinfo-data', constraint: '>= 0', direct: true, manifestPath: 'app/Gemfile.lock' }]);
  });

  it('is sorted and counts every locked gem once', () => {
    expect(decls.map((d) => d.name)).toEqual([...decls.map((d) => d.name)].sort());
    expect(decls).toHaveLength(14);
    expect(decls.filter((d) => d.direct).map((d) => d.name)).toEqual(['actionpack', 'local_tool', 'nokogiri', 'pg', 'rspec-core', 'sidekiq', 'tzinfo-data', 'webpush']);
  });

  it('every resolved version is a valid Gem::Version', () => {
    const s = new RubyGemsVersionScheme();
    for (const d of decls) if (d.resolved) expect(s.isValid(d.resolved)).toBe(true);
  });
});

describe('parseGemfile', () => {
  const deps = parseGemfile(GEMFILE);
  const get = (n: string) => deps.find((d) => d.name === n);

  it('reads requirements, normalised as Bundler writes them', () => {
    expect(get('actionpack')).toMatchObject({ requirement: '~> 6.1.4', groups: ['default'], source: 'rubygems' });
    expect(get('pg')?.requirement).toBe('~> 1.3');
    expect(get('nokogiri')?.requirement).toBe('~> 1.13, >= 1.13.4');
    expect(get('exact_pin')?.requirement).toBe('= 1.2.3');
  });

  it('tracks group blocks, inline groups, optional groups, and merges duplicates', () => {
    expect(get('rspec-core')?.groups).toEqual(['development', 'test']);
    expect(get('capybara')?.groups).toEqual(['test']);
    expect(get('rubocop')?.groups).toEqual(['development']);
    expect(get('sidekiq')?.groups).toEqual(['default', 'development', 'test']);
    expect(get('devise_pam_authenticatable2')).toMatchObject({ groups: ['pam_authentication'], optional: true });
    expect(get('racc')?.groups).toEqual(['default']); // platforms block is not a group
  });

  it('detects development-only gems', () => {
    expect(isDevelopmentOnly(get('rspec-core')!)).toBe(true);
    expect(isDevelopmentOnly(get('capybara')!)).toBe(true);
    expect(isDevelopmentOnly(get('sidekiq')!)).toBe(false); // also in the default group
    expect(isDevelopmentOnly(get('pg')!)).toBe(false);
  });

  it('marks git/github/path gems and skips dynamic names', () => {
    expect(get('webpush')?.source).toBe('git');
    expect(get('local_tool')?.source).toBe('path');
    expect(deps.some((d) => d.name.includes('ENV'))).toBe(false);
  });
});

describe('parseRubyGemsManifest (Gemfile)', () => {
  it('resolves declared gems from the lockfile when given', () => {
    const decls = parseRubyGemsManifest('Gemfile', GEMFILE, { path: 'Gemfile.lock', content: LOCK });
    const by = (n: string) => decls.find((d) => d.name === n);
    expect(by('nokogiri')).toEqual({ name: 'nokogiri', constraint: '~> 1.13, >= 1.13.4', resolved: '1.13.4', direct: true, manifestPath: 'Gemfile' });
    expect(by('webpush')?.resolved).toBeUndefined();
    expect(by('webpush')?.constraint).toMatch(/^git:/);
    expect(by('capybara')).toEqual({ name: 'capybara', constraint: '~> 3.36', direct: true, manifestPath: 'Gemfile' });
  });

  it('without a lockfile, only exact pins are resolved', () => {
    const decls = parseRubyGemsManifest('Gemfile', GEMFILE);
    expect(decls.filter((d) => d.resolved).map((d) => [d.name, d.resolved])).toEqual([['exact_pin', '1.2.3']]);
    expect(decls.every((d) => d.direct)).toBe(true);
  });

  it('is reachable through the adapter', () => {
    const a = new RubyGemsAdapter({ http: new RecordedHttpClient({}), scheme: new RubyGemsVersionScheme() });
    expect(a.parseManifest('Gemfile.lock', LOCK)).toEqual(parseRubyGemsManifest('Gemfile.lock', LOCK));
  });
});

describe('manifest path predicates', () => {
  it('recognises Bundler file names', () => {
    expect(isGemfileLock('Gemfile.lock')).toBe(true);
    expect(isGemfileLock('sub/dir/Gemfile.lock')).toBe(true);
    expect(isGemfileLock('gems.locked')).toBe(true);
    expect(isGemfileLock('MyGemfile.lock')).toBe(false);
    expect(isGemfile('Gemfile')).toBe(true);
    expect(isGemfile('gems.rb')).toBe(true);
    expect(isGemfile('Gemfile.lock')).toBe(false);
  });
});
