import { describe, expect, it } from 'vitest';
import { sourceLink } from '../../src/git/links.js';

const SHA = '0123456789abcdef0123456789abcdef01234567';

describe('sourceLink', () => {
  it('GitHub: blob at the revision with #L anchor; default provider is github', () => {
    expect(sourceLink({ repo: 'acme/shop', revision: SHA, path: 'services/payments/package.json', line: 23 }))
      .toBe(`https://github.com/acme/shop/blob/${SHA}/services/payments/package.json#L23`);
    expect(sourceLink({ provider: 'github', repo: 'acme/shop', path: 'go.mod' })).toBe('https://github.com/acme/shop/blob/HEAD/go.mod');
  });

  it('GitHub Enterprise host', () => {
    expect(sourceLink({ provider: 'github', host: 'https://ghe.example.com/', repo: 'a/b', revision: SHA, path: 'pom.xml', line: 7 }))
      .toBe(`https://ghe.example.com/a/b/blob/${SHA}/pom.xml#L7`);
  });

  it('GitLab cloud and self-managed (subgroups, -/blob)', () => {
    expect(sourceLink({ provider: 'gitlab', repo: 'grp/sub/app', revision: SHA, path: 'Gemfile', line: 4 }))
      .toBe(`https://gitlab.com/grp/sub/app/-/blob/${SHA}/Gemfile#L4`);
    expect(sourceLink({ provider: 'gitlab', host: 'https://git.example.com/gitlab', repo: 'grp/app', revision: 'main', path: 'a b/requirements.txt', line: 1 }))
      .toBe('https://git.example.com/gitlab/grp/app/-/blob/main/a%20b/requirements.txt#L1');
  });

  it('Bitbucket Cloud: #lines-N', () => {
    expect(sourceLink({ provider: 'bitbucket', repo: 'ws/repo', revision: SHA, path: 'composer.json', line: 12 }))
      .toBe(`https://bitbucket.org/ws/repo/src/${SHA}/composer.json#lines-12`);
  });

  it('Azure DevOps: path/version/line query', () => {
    expect(sourceLink({ provider: 'azure-devops', repo: 'org/proj/repo', revision: SHA, path: 'src/App/App.csproj', line: 9 }))
      .toBe(`https://dev.azure.com/org/proj/_git/repo?path=/src/App/App.csproj&version=GC${SHA}&line=9&lineEnd=10&lineStartColumn=1&lineEndColumn=1&lineStyle=plain&_a=contents`);
    expect(sourceLink({ provider: 'azure-devops', repo: 'org/proj/repo', revision: 'main', path: 'package.json' }))
      .toBe('https://dev.azure.com/org/proj/_git/repo?path=/package.json&version=GBmain');
  });

  it('Gitea: src/commit for a sha, src/branch for a branch; needs a revision', () => {
    expect(sourceLink({ provider: 'gitea', host: 'https://gitea.example.com', repo: 'o/r', revision: SHA, path: 'Cargo.toml', line: 3 }))
      .toBe(`https://gitea.example.com/o/r/src/commit/${SHA}/Cargo.toml#L3`);
    expect(sourceLink({ provider: 'gitea', host: 'https://gitea.example.com', repo: 'o/r', revision: 'main', path: 'Cargo.toml' }))
      .toBe('https://gitea.example.com/o/r/src/branch/main/Cargo.toml');
    expect(sourceLink({ provider: 'gitea', host: 'https://gitea.example.com', repo: 'o/r', path: 'Cargo.toml' })).toBeUndefined();
  });

  it('never forms an unsafe or guessed link', () => {
    expect(sourceLink({ provider: 'generic', host: 'https://x', repo: 'a/b', path: 'p' })).toBeUndefined();
    expect(sourceLink({ repo: 'a/b', path: '../etc/passwd' })).toBeUndefined();
    expect(sourceLink({ repo: 'a/b/c', path: 'package.json' })).toBeUndefined();
    expect(sourceLink({ provider: 'gitlab', host: 'javascript:alert(1)', repo: 'a/b', path: 'p' })).toBeUndefined();
    expect(sourceLink({ provider: 'gitlab', host: 'https://user:pw@git.example.com', repo: 'a/b', path: 'p' })).toBeUndefined();
    expect(sourceLink({ repo: 'a/b', revision: 'main\nx', path: 'p' })).toBeUndefined();
    expect(sourceLink({ repo: 'a/b', path: 'p', line: 0 })).toBe('https://github.com/a/b/blob/HEAD/p');
    expect(sourceLink({ repo: 'a/b', path: './p#x?', line: 2 })).toBe('https://github.com/a/b/blob/HEAD/p%23x%3F#L2');
  });
});
