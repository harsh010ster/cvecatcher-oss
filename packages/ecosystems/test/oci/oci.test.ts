import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LOG4J, RecordingLogger, SimpleSemverScheme } from '@cvecatcher/contracts/fakes';
import { RegistryResponseError } from '../../src/maven/index.js';
import { familiarName, OciAdapter, parseDockerfile, parseImageReference, sameImage, tagFamily } from '../../src/oci/index.js';
import { nextLink, parseBearerChallenge } from '../../src/oci/adapter.js';
import { dockerfileInstructions, substitute } from '../../src/oci/dockerfile.js';
import { AuthAwareRecordedHttpClient, type Recording } from './recorded.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const NOW = '2026-01-01T00:00:00Z';
const TOKEN = 'test-token-not-a-secret';
const TAGS = 'https://registry-1.docker.io/v2/library/node/tags/list';
const TAGS_P2 = 'https://registry-1.docker.io/v2/library/node/tags/list?last=20.11.1-alpine3.19&n=13';
const TOKEN_URL = 'https://auth.docker.io/token?scope=repository%3Alibrary%2Fnode%3Apull&service=registry.docker.io';

/** Recorded Docker Hub flow: anonymous 401 + challenge, anonymous token, two pages linked by `Link`. */
const HUB: Record<string, Recording> = {
  [`GET ${TAGS}`]: {
    status: 401,
    headers: { 'www-authenticate': 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/node:pull"', 'docker-distribution-api-version': 'registry/2.0' },
    body: { errors: [{ code: 'UNAUTHORIZED', message: 'authentication required', detail: [{ Type: 'repository', Class: '', Name: 'library/node', Action: 'pull' }] }] },
  },
  [`GET ${TOKEN_URL}`]: { body: { token: TOKEN, access_token: TOKEN, expires_in: 300, issued_at: '2026-01-01T00:00:00.000000000Z' } },
  [`GET ${TAGS} | Bearer ${TOKEN}`]: { headers: { link: '</v2/library/node/tags/list?last=20.11.1-alpine3.19&n=13>; rel="next"' }, body: fx('node-tags.page1.json') },
  [`GET ${TAGS_P2} | Bearer ${TOKEN}`]: { body: fx('node-tags.page2.json') },
};

const ociAdv = (id: string, pkg: string, fixed: string, versions?: string[]): Advisory => ({
  ...ADV_LOG4J, id, aliases: [], kev: undefined, epss: undefined,
  affected: [{ ecosystem: 'oci', packageName: pkg, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }], ...(versions ? { versions } : {}) }],
});
/** Hypothetical: node images below 20.12 bundle a vulnerable OpenSSL. */
const NODE_ADV = ociAdv('CVE-2099-0001', 'node', '20.12');

function adapter(rec: Record<string, Recording> = HUB, over: Partial<ConstructorParameters<typeof OciAdapter>[0]> = {}) {
  const http = new AuthAwareRecordedHttpClient(rec);
  const logger = new RecordingLogger();
  return { http, logger, a: new OciAdapter({ http, scheme: new SimpleSemverScheme('oci'), logger, ...over }) };
}

ecosystemAdapterConformance('oci (recorded Docker Hub)', () => adapter().a, {
  packageName: 'node', vulnerable: '20.11-alpine', expectedFix: '20.12-alpine', advisory: NODE_ADV,
});

describe('OciAdapter.listVersions', () => {
  it('authenticates with the bearer challenge, follows Link pagination and dedupes', async () => {
    const { a, http, logger } = adapter();
    const tags = (await a.listVersions('node')).map((v) => v.version);
    expect(http.requests).toEqual([`GET ${TAGS}`, `GET ${TOKEN_URL}`, `GET ${TAGS} | Bearer ${TOKEN}`, `GET ${TAGS_P2} | Bearer ${TOKEN}`]);
    expect(tags).toHaveLength(21);
    expect(tags).toContain('20.12-alpine');
    // the token never reaches the logs
    expect(JSON.stringify(logger.lines)).not.toContain(TOKEN);
  });
  it('reuses the cached token', async () => {
    const { a, http } = adapter();
    await a.listVersions('docker.io/library/node');
    await a.listVersions('node');
    expect(http.requests.filter((r) => r.includes('auth.docker.io'))).toHaveLength(1);
    expect(http.requests.slice(4)).toEqual([`GET ${TAGS} | Bearer ${TOKEN}`, `GET ${TAGS_P2} | Bearer ${TOKEN}`]);
  });
  it('sends basic credentials to the token endpoint of private registries', async () => {
    const tags = 'https://ghcr.io/v2/acme/base/tags/list';
    const tokenUrl = 'https://ghcr.io/token?scope=repository%3Aacme%2Fbase%3Apull&service=ghcr.io';
    const basic = `Basic ${Buffer.from('bot:pat').toString('base64')}`;
    const { a } = adapter({
      [`GET ${tags}`]: { status: 401, headers: { 'WWW-Authenticate': 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:acme/base:pull"' }, body: '' },
      [`GET ${tokenUrl} | ${basic}`]: { body: { token: 'ghcr-token' } },
      [`GET ${tags} | Bearer ghcr-token`]: { body: { name: 'acme/base', tags: ['v1.4', 'v1.5'] } },
    }, { credentials: async (r) => (r === 'ghcr.io' ? { username: 'bot', password: 'pat' } : null) });
    expect(await a.listVersions('ghcr.io/acme/base')).toEqual([{ version: 'v1.4' }, { version: 'v1.5' }]);
  });
  it('returns [] for unknown repositories and throws on errors', async () => {
    const { a } = adapter({
      'GET https://quay.io/v2/acme/missing/tags/list': { status: 404, body: '' },
      'GET https://quay.io/v2/acme/broken/tags/list': { status: 500, body: '' },
      'GET https://quay.io/v2/acme/basic/tags/list': { status: 401, headers: { 'www-authenticate': 'Basic realm="quay"' }, body: '' },
    });
    expect(await a.listVersions('quay.io/acme/missing')).toEqual([]);
    await expect(a.listVersions('quay.io/acme/broken')).rejects.toBeInstanceOf(RegistryResponseError);
    await expect(a.listVersions('quay.io/acme/basic')).rejects.toBeInstanceOf(RegistryResponseError);
  });
  it('caps pagination', async () => {
    const { a, logger } = adapter(HUB, { maxPages: 1 });
    expect(await a.listVersions('node')).toHaveLength(13);
    expect(logger.lines.some((l) => l.msg.includes('truncated'))).toBe(true);
  });
  it('releaseNotes is empty', async () => {
    expect(await adapter().a.releaseNotes('node', '20.11-alpine', '20.12-alpine')).toBe('');
  });
});

describe('OciAdapter.minimalSafeUpgrade', () => {
  it('stays in the tag family: node:20.11-alpine -> node:20.12-alpine', async () => {
    const fix = await adapter().a.minimalSafeUpgrade({ packageName: 'node', currentVersion: '20.11-alpine', advisory: NODE_ADV, otherAdvisories: [], now: NOW });
    expect(fix).toEqual({
      currentVersion: '20.11-alpine', targetVersion: '20.12-alpine', bump: 'minor',
      fixedVersions: ['20.12-alpine', '20.13-alpine', '21.0-alpine', '22.1-alpine'],
      remainingAdvisories: [], withinConstraint: true, foundAt: NOW,
    });
  });
  it('never jumps OS flavour or precision', async () => {
    const { a } = adapter();
    const bookworm = await a.minimalSafeUpgrade({ packageName: 'node', currentVersion: '20.11-bookworm', advisory: NODE_ADV, otherAdvisories: [], now: NOW });
    expect(bookworm?.fixedVersions).toEqual(['20.12-bookworm']);
    const slim = await a.minimalSafeUpgrade({ packageName: 'node', currentVersion: '20.11-slim', advisory: NODE_ADV, otherAdvisories: [], now: NOW });
    expect(slim).toBeNull(); // no 20.12-slim tag exists in the recording
    const patch = await a.minimalSafeUpgrade({ packageName: 'node', currentVersion: '20.11.0-alpine', advisory: NODE_ADV, otherAdvisories: [], now: NOW });
    expect(patch?.fixedVersions).toEqual(['20.12.0-alpine']);
    const plain = await a.minimalSafeUpgrade({ packageName: 'node', currentVersion: '20.11', advisory: NODE_ADV, otherAdvisories: [], now: NOW });
    expect(plain?.targetVersion).toBe('20.12');
  });
  it('matches advisories across image-name spellings and honours full-tag version lists', async () => {
    const { a } = adapter();
    const hubAdv = ociAdv('CVE-2099-0002', 'docker.io/library/node', '20.12', ['20.12-alpine']);
    const fix = await a.minimalSafeUpgrade({ packageName: 'node', currentVersion: '20.11-alpine', advisory: hubAdv, otherAdvisories: [], now: NOW });
    expect(fix?.targetVersion).toBe('20.13-alpine');
  });
  it('fills remainingAdvisories and returns null for non-numeric tags', async () => {
    const { a } = adapter();
    const other = ociAdv('CVE-2099-0003', 'node', '21.0');
    const fix = await a.minimalSafeUpgrade({ packageName: 'node', currentVersion: '20.11-alpine', advisory: NODE_ADV, otherAdvisories: [other], now: NOW });
    expect(fix).toMatchObject({ targetVersion: '21.0-alpine', bump: 'major', remainingAdvisories: [] });
    expect(await a.minimalSafeUpgrade({ packageName: 'node', currentVersion: 'lts-alpine', advisory: NODE_ADV, otherAdvisories: [], now: NOW })).toBeNull();
  });
});

describe('OciAdapter.parseManifest (Dockerfile)', () => {
  it('extracts FROM images with ARG substitution, skipping stages, scratch and unresolved refs', () => {
    const m = 'deploy/Dockerfile';
    expect(adapter().a.parseManifest(m, fx('Dockerfile'))).toEqual([
      { name: 'ghcr.io/acme/distroless-base', constraint: 'v1.4', resolved: 'v1.4', direct: true, manifestPath: m },
      { name: 'golang', constraint: '1.22.4-bookworm', resolved: '1.22.4-bookworm', direct: true, manifestPath: m },
      { name: 'node', constraint: '20.11-alpine', resolved: '20.11-alpine', direct: true, manifestPath: m },
      { name: 'redis', constraint: 'latest', direct: true, manifestPath: m },
    ]);
  });
  it('applies build args over ARG defaults', () => {
    const { a } = adapter(HUB, { buildArgs: { NODE_VERSION: '22.1', UNSET: 'quay.io' } });
    const names = a.parseManifest('Dockerfile', fx('Dockerfile')).map((d) => `${d.name}:${d.constraint}`);
    expect(names).toContain('node:22.1-alpine');
    expect(names).toContain('quay.io/mystery:1.0');
  });
  it('handles digest-only references and the escape directive', () => {
    const df = '# escape=`\nFROM alpine@sha256:abc `\n  AS a\nFROM a\n';
    expect(parseDockerfile('Dockerfile', df)).toEqual([{ name: 'alpine', constraint: '', direct: true, manifestPath: 'Dockerfile' }]);
    expect(dockerfileInstructions(df)).toEqual(['FROM alpine@sha256:abc    AS a', 'FROM a']);
  });
});

describe('oci helpers', () => {
  it('parses and normalises image references', () => {
    expect(parseImageReference('node:20-alpine')).toEqual({ registry: 'docker.io', repository: 'library/node', tag: '20-alpine' });
    expect(parseImageReference('localhost:5000/team/app')).toEqual({ registry: 'localhost:5000', repository: 'team/app' });
    expect(parseImageReference('ghcr.io/acme/app:v1@sha256:ff')).toEqual({ registry: 'ghcr.io', repository: 'acme/app', tag: 'v1', digest: 'sha256:ff' });
    expect(familiarName(parseImageReference('index.docker.io/library/node'))).toBe('node');
    expect(familiarName(parseImageReference('bitnami/redis'))).toBe('bitnami/redis');
    expect(() => parseImageReference('Node:1')).toThrow();
    expect(sameImage('node', 'docker.io/library/node:20')).toBe(true);
    expect(sameImage('node', 'ghcr.io/library/node')).toBe(false);
  });
  it('splits tags into version and family', () => {
    expect(tagFamily('20.11-alpine')).toEqual({ version: '20.11', family: '|2|-alpine' });
    expect(tagFamily('20.11.1-alpine3.19')).toEqual({ version: '20.11.1', family: '|3|-alpine3.19' });
    expect(tagFamily('v1.4')).toEqual({ version: '1.4', family: 'v|2|' });
    expect(tagFamily('latest')).toBeNull();
  });
  it('parses auth challenges, Link headers and variables', () => {
    expect(parseBearerChallenge('Bearer realm="https://a/token",service="s",scope="repository:x:pull"')).toEqual({ realm: 'https://a/token', params: { service: 's', scope: 'repository:x:pull' } });
    expect(parseBearerChallenge('Basic realm="x"')).toBeNull();
    expect(nextLink('</v2/x/tags/list?last=a&n=2>; rel="next"', 'https://r.example/v2/x/tags/list')).toBe('https://r.example/v2/x/tags/list?last=a&n=2');
    expect(nextLink(undefined, 'https://r')).toBeNull();
    const vars = new Map([['A', '1'], ['E', '']]);
    expect(substitute('$A ${A} ${B:-d} ${E:-d} ${A:+set} ${B:+set} $B', vars)).toBe('1 1 d d set  $B');
  });
});
