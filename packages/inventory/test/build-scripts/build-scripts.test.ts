import { describe, expect, it } from 'vitest';
import {
  BuildScriptInstallSource, cmakeCalls, distroOfImage, downloadRef, gitRef, matchByCommit, memoryCodeTree, nameVersionFromArchive,
  readCmake, readDockerfile, readFlatpakModules, readMesonWrap, releaseVersionFromTag, substitute, type GitCommitMatcher,
} from '../../src/vendored/index.js';

const brief = (r: { installs: { how: string; ecosystem: string; name: string; version: string; matchable: boolean; purl: string; line: number }[] }) =>
  r.installs.map((i) => `${i.line} ${i.how} ${i.ecosystem} ${i.name}@${i.version} ${i.matchable ? 'match' : 'no-match'} ${i.purl}`);

describe('helpers', () => {
  it('tags, archives and download URLs', () => {
    expect(releaseVersionFromTag('v1.2.3')).toBe('1.2.3');
    expect(releaseVersionFromTag('curl-8_5_0', 'curl')).toBe('8.5.0');
    expect(releaseVersionFromTag('release-1.12.1')).toBe('1.12.1');
    expect(releaseVersionFromTag('main')).toBeNull();
    expect(releaseVersionFromTag('20230802')).toBeNull();
    expect(nameVersionFromArchive('zlib-1.3.1.tar.gz')).toEqual({ name: 'zlib', version: '1.3.1' });
    expect(nameVersionFromArchive('node-v20.11.1-linux-x64.tar.xz')).toEqual({ name: 'node', version: '20.11.1' });
    expect(nameVersionFromArchive('README.md')).toBeNull();
    expect(downloadRef('https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz')).toMatchObject({ name: 'zlib', version: '1.3.1', purl: 'pkg:github/madler/zlib@1.3.1', cpe: { vendor: 'zlib', product: 'zlib' } });
    expect(downloadRef('https://www.openssl.org/source/openssl-3.0.13.tar.gz')).toMatchObject({ name: 'openssl', version: '3.0.13', cpe: { vendor: 'openssl', product: 'openssl' } });
    expect(downloadRef('https://example.com/install.sh')).toBeNull();
    expect(gitRef('https://github.com/curl/curl.git', 'curl-8_5_0')).toMatchObject({ name: 'curl', version: '8.5.0', certainty: 'resolved' });
    expect(gitRef('git@github.com:nlohmann/json.git', 'a'.repeat(40))).toMatchObject({ name: 'json', version: '', commit: 'a'.repeat(40), certainty: 'exact', purl: `pkg:github/nlohmann/json@${'a'.repeat(40)}` });
  });

  it('base image distros', () => {
    expect(distroOfImage('alpine:3.19.1')).toEqual({ name: 'alpine', version: '3.19' });
    expect(distroOfImage('debian:bookworm-slim')).toEqual({ name: 'debian', version: '12' });
    expect(distroOfImage('ubuntu:22.04')).toEqual({ name: 'ubuntu', version: '22.04' });
    expect(distroOfImage('python:3.12-slim-bookworm')).toEqual({ name: 'debian', version: '12' });
    expect(distroOfImage('node:20-alpine3.18')).toEqual({ name: 'alpine', version: '3.18' });
    expect(distroOfImage('python:3.12')).toBeNull();
  });

  it('variable substitution', () => {
    expect(substitute('a-${V}-$W-${X:-d}', new Map([['V', '1'], ['W', '2']]))).toBe('a-1-2-d');
  });
});

describe('Dockerfile', () => {
  const df = [
    '# syntax=docker/dockerfile:1',
    'ARG PY_VER=3.12',
    'FROM python:${PY_VER}-slim-bookworm AS build',
    'ARG REQUESTS_VERSION=2.31.0',
    'ENV ZLIB_VERSION=1.3.1',
    'RUN pip install --no-cache-dir requests==${REQUESTS_VERSION} "flask>=2.0" gunicorn \\',
    '    # a comment inside the continuation',
    '    && python -m pip install urllib3==1.26.18 -r requirements.txt',
    'RUN apt-get update && apt-get install -y --no-install-recommends curl=7.88.1-10+deb12u5 ca-certificates \\',
    ' && rm -rf /var/lib/apt/lists/*',
    'RUN curl -fsSL https://zlib.net/zlib-${ZLIB_VERSION}.tar.gz | tar xz && cd zlib-${ZLIB_VERSION} && ./configure',
    'RUN npm install -g npm@10.2.4 yarn @angular/cli@17.0.0',
    'RUN gem install bundler -v 2.4.22 && go install github.com/golangci/golangci-lint/cmd/golangci-lint@v1.55.2',
    'FROM alpine:3.19',
    'RUN apk add --no-cache openssl=3.1.4-r5 musl',
    'RUN <<EOF',
    'pip install pyyaml==6.0.1',
    'EOF',
    'FROM build AS final',
    'RUN cargo install ripgrep --version 14.1.0 && wget -q https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-linux-amd64',
  ].join('\n');

  it('reads pinned installs per stage with the right distro, and names unpinned ones as gaps', () => {
    const r = readDockerfile('Dockerfile', df);
    expect(brief(r)).toEqual([
      '6 dockerfile:pip pypi requests@2.31.0 match pkg:pypi/requests@2.31.0',
      '6 dockerfile:pip pypi flask@2.0 no-match pkg:pypi/flask',
      '6 dockerfile:pip pypi urllib3@1.26.18 match pkg:pypi/urllib3@1.26.18',
      '9 dockerfile:apt-get deb curl@7.88.1-10+deb12u5 match pkg:deb/debian/curl@7.88.1-10%2Bdeb12u5?distro=debian-12',
      '11 dockerfile:curl generic zlib@1.3.1 match pkg:generic/zlib@1.3.1?download_url=https%3A%2F%2Fzlib.net%2Fzlib-1.3.1.tar.gz',
      '12 dockerfile:npm npm npm@10.2.4 match pkg:npm/npm@10.2.4',
      '12 dockerfile:npm npm @angular/cli@17.0.0 match pkg:npm/%40angular/cli@17.0.0',
      '13 dockerfile:gem rubygems bundler@2.4.22 match pkg:gem/bundler@2.4.22',
      '13 dockerfile:go-install go github.com/golangci/golangci-lint/cmd/golangci-lint@v1.55.2 match pkg:golang/github.com/golangci/golangci-lint/cmd/golangci-lint@v1.55.2',
      '15 dockerfile:apk apk openssl@3.1.4-r5 match pkg:apk/alpine/openssl@3.1.4-r5?distro=alpine-3.19',
      '16 dockerfile:pip pypi pyyaml@6.0.1 match pkg:pypi/pyyaml@6.0.1',
      '20 dockerfile:cargo-install cargo ripgrep@14.1.0 match pkg:cargo/ripgrep@14.1.0',
      '20 dockerfile:wget generic jq@1.7.1 match pkg:github/jqlang/jq@1.7.1',
    ]);
    expect(r.installs.find((i) => i.name === 'curl')!.distro).toEqual({ name: 'debian', version: '12' });
    expect(r.gaps).toEqual([
      'build-script: Dockerfile installs 1 unpinned apk package(s) (musl); the version is decided at build time, so they are not inventoried',
      'build-script: Dockerfile installs 1 unpinned apt-get package(s) (ca-certificates); the version is decided at build time, so they are not inventoried',
      'build-script: Dockerfile installs 1 unpinned npm package(s) (yarn); the version is decided at build time, so they are not inventoried',
      'build-script: Dockerfile installs 1 unpinned pip package(s) (gunicorn); the version is decided at build time, so they are not inventoried',
    ]);
  });

  it('an os package pin on an unknown base is unresolved, never matched', () => {
    const r = readDockerfile('x/Dockerfile', 'FROM mycorp/base:1\nRUN apt-get install -y libxml2=2.9.14+dfsg-1.3\n');
    expect(r.installs[0]).toMatchObject({ matchable: false, versionStatus: 'unresolved' });
    expect(r.gaps[0]).toMatch(/base image's distro is unknown/);
  });
});

describe('CMake', () => {
  it('FetchContent / ExternalProject / CPM, with set() variables and comments', () => {
    const cm = [
      'set(JSON_TAG v3.11.3)',
      'include(FetchContent)',
      'FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json.git GIT_TAG ${JSON_TAG}) # pinned',
      'FetchContent_Declare(',
      '  googletest',
      '  URL https://github.com/google/googletest/archive/03597a01ee50ed33e9dfd640b249b4be3799d395.zip',
      ')',
      'FetchContent_Declare(zlib',
      '  GIT_REPOSITORY https://github.com/madler/zlib',
      '  GIT_TAG 51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf # v1.3.1',
      ')',
      'ExternalProject_Add(curl_ext URL https://curl.se/download/curl-8.5.0.tar.xz URL_HASH SHA256=abc)',
      'FetchContent_Declare(fmt GIT_REPOSITORY https://github.com/fmtlib/fmt GIT_TAG master)',
      'CPMAddPackage("gh:gabime/spdlog@1.12.0")',
      'CPMAddPackage(NAME Catch2 GITHUB_REPOSITORY catchorg/Catch2 VERSION 3.4.0)',
      'FetchContent_Declare(x GIT_REPOSITORY ${X_REPO} GIT_TAG v1)',
    ].join('\n');
    expect(cmakeCalls('foo(a "b c" d) # x\nbar()').map((c) => [c.name, c.args])).toEqual([['foo', ['a', 'b c', 'd']], ['bar', []]]);
    const r = readCmake('CMakeLists.txt', cm);
    expect(brief(r)).toEqual([
      '3 cmake:FetchContent generic json@3.11.3 match pkg:github/nlohmann/json@3.11.3',
      '4 cmake:FetchContent generic googletest@ no-match pkg:github/google/googletest@03597a01ee50ed33e9dfd640b249b4be3799d395',
      '8 cmake:FetchContent generic zlib@ no-match pkg:github/madler/zlib@51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf',
      '12 cmake:ExternalProject generic curl@8.5.0 match pkg:generic/curl@8.5.0?download_url=https%3A%2F%2Fcurl.se%2Fdownload%2Fcurl-8.5.0.tar.xz',
      '14 cmake:CPM generic spdlog@1.12.0 match pkg:github/gabime/spdlog@1.12.0',
      '15 cmake:CPM generic catch2@3.4.0 match pkg:github/catchorg/catch2@3.4.0',
    ]);
    expect(r.installs[2]).toMatchObject({ commit: '51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf', repo: 'https://github.com/madler/zlib', cpe: { vendor: 'zlib', product: 'zlib' } });
    expect(r.gaps).toEqual([
      'build-script: CMakeLists.txt:13 cmake:FetchContent fmt follows master of https://github.com/fmtlib/fmt (a branch); the commit is decided at build time',
      'build-script: CMakeLists.txt:16 cmake:FetchContent x: download location uses variables defined elsewhere; not inventoried',
    ].sort());
  });
});

describe('Meson wraps and Flatpak modules', () => {
  it('wrap-file (wrapdb version) and wrap-git (revision)', () => {
    expect(brief(readMesonWrap('subprojects/zlib.wrap', '[wrap-file]\ndirectory = zlib-1.3.1\nsource_url = http://zlib.net/fossils/zlib-1.3.1.tar.gz\nsource_filename = zlib-1.3.1.tar.gz\nwrapdb_version = 1.3.1-1\n'))).toEqual([
      '1 meson:wrap-file generic zlib@1.3.1 match pkg:generic/zlib@1.3.1?download_url=http%3A%2F%2Fzlib.net%2Ffossils%2Fzlib-1.3.1.tar.gz',
    ]);
    expect(brief(readMesonWrap('subprojects/libuv.wrap', '[wrap-git]\nurl = https://github.com/libuv/libuv.git\nrevision = v1.48.0\n'))).toEqual(['1 meson:wrap-git generic libuv@1.48.0 match pkg:github/libuv/libuv@1.48.0']);
    expect(readMesonWrap('subprojects/x.wrap', '[wrap-git]\nurl = https://github.com/a/x.git\nrevision = head\n').gaps).toHaveLength(1);
  });

  it('Flatpak JSON modules with versioned archives and git tags', () => {
    const manifest = JSON.stringify({
      'app-id': 'org.example.App', runtime: 'org.freedesktop.Platform', 'runtime-version': '23.08',
      modules: [
        { name: 'libjpeg', sources: [{ type: 'archive', url: 'https://github.com/libjpeg-turbo/libjpeg-turbo/releases/download/3.0.1/libjpeg-turbo-3.0.1.tar.gz', sha256: 'x' }] },
        { name: 'x264', sources: [{ type: 'git', url: 'https://code.videolan.org/videolan/x264.git', commit: 'b'.repeat(40) }] },
        { name: 'app', sources: [{ type: 'dir', path: '.' }] },
      ],
    });
    expect(brief(readFlatpakModules('org.example.App.json', manifest))).toEqual([
      '1 flatpak:module generic libjpeg-turbo@3.0.1 match pkg:github/libjpeg-turbo/libjpeg-turbo@3.0.1',
      `1 flatpak:module generic x264@ no-match pkg:generic/x264@${'b'.repeat(40)}?vcs_url=https%3A%2F%2Fcode.videolan.org%2Fvideolan%2Fx264.git`,
    ]);
  });
});

describe('BuildScriptInstallSource', () => {
  const files = {
    '.gitmodules': '[submodule "zlib"]\n\tpath = third_party/zlib\n\turl = https://github.com/madler/zlib.git\n[submodule "doc"]\n\tpath = docs/theme\n\turl = https://github.com/a/theme\n[submodule "missing"]\n\tpath = ext/missing\n\turl = https://github.com/a/missing\n',
    'docker/Dockerfile': 'FROM alpine:3.19\nRUN pip install requests==2.31.0\n',
    'src/main.c': 'int main(){}',
  };
  const gitlinks = { 'third_party/zlib': '51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf', 'docs/theme': 'c'.repeat(40) };

  it('submodule commits come from the tree gitlinks; assets carry commit, repo, CPE and dev scope', async () => {
    const reads: string[] = [];
    const t = memoryCodeTree(files, gitlinks);
    const r = await new BuildScriptInstallSource().scan({ tree: { list: () => t.list(), read: async (p) => { reads.push(p); return t.read(p); } }, tenantId: 't' as never, targetId: 'r', options: { enabled: true } });
    expect(reads.sort()).toEqual(['.gitmodules', 'docker/Dockerfile']);
    expect(r.components.map((c) => [c.asset.location.manifestPath, c.asset.purl, c.asset.version, c.asset.versionStatus, c.asset.location.scope, c.commit])).toEqual([
      ['docker/Dockerfile', 'pkg:pypi/requests@2.31.0', '2.31.0', undefined, undefined, undefined],
      ['docs/theme/', `pkg:github/a/theme@${'c'.repeat(40)}`, 'c'.repeat(40), 'unresolved', 'development', 'c'.repeat(40)],
      ['third_party/zlib/', 'pkg:github/madler/zlib@51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf', '51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf', 'unresolved', undefined, '51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf'],
    ]);
    expect(r.components[2]!.asset.cpe).toBe('cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*');

    // commit-identified components go to the OSV GIT range matcher (WP-130; fake here)
    const fake: GitCommitMatcher = { affected: async ({ repo, commit }) => (repo.includes('madler/zlib') && commit.startsWith('51b7') ? ['CVE-2023-45853'] : []) };
    const hits = await matchByCommit(r.components, fake);
    expect([...hits.entries()]).toEqual([[r.components[2]!.asset.id, ['CVE-2023-45853']]]);
  });

  it('skips submodules another detector identified, and reads nothing when disabled', async () => {
    const t = memoryCodeTree(files, gitlinks);
    const r = await new BuildScriptInstallSource().scan({ tree: t, tenantId: 't' as never, targetId: 'r', options: { enabled: true }, identifiedRoots: ['third_party/zlib/'] });
    expect(r.components.map((c) => c.asset.location.manifestPath)).toEqual(['docker/Dockerfile', 'docs/theme/']);
    const off = await new BuildScriptInstallSource().scan({ tree: t, tenantId: 't' as never, targetId: 'r', options: { enabled: false } });
    expect(off.components).toEqual([]);
  });
});

describe('cmakeCalls on large or adversarial files (integrator, wave 23 review)', () => {
  it('keeps line numbers across bracket comments and handles an unterminated one', () => {
    expect(cmakeCalls('x(1)\n#[[ a\nb ]]\ny(2)\n').map((c) => [c.name, c.line])).toEqual([['x', 1], ['y', 4]]);
    expect(cmakeCalls('#[[ open\n'.repeat(50_000) + 'z(3)\n')).toHaveLength(1);
  });
  it('a 2 MiB file of calls parses completely (line numbers counted linearly)', () => {
    const calls = cmakeCalls('a()\n'.repeat(512 * 1024));
    expect(calls).toHaveLength(512 * 1024);
    expect(calls.at(-1)!.line).toBe(512 * 1024);
  });
});

describe('URLs with credentials (integrator, wave 23 review)', () => {
  it('never stores userinfo, query or fragment in a purl or repo', () => {
    const g = gitRef('https://oauth2:SECRET@gitlab.example.com/team/lib.git', 'v1.2.3');
    expect(JSON.stringify(g)).not.toContain('SECRET');
    const d = downloadRef('https://user:SECRET@downloads.example.com/zlib-1.3.1.tar.gz?token=SECRET2#x');
    expect(JSON.stringify(d)).not.toMatch(/SECRET/);
    expect(d?.version).toBe('1.3.1');
  });
});
