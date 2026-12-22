/**
 * WP-42 (dogfood round 2 issues 1, 2, 17): a CLI scan names every manifest it did not read, survives a crashing cdxgen
 * extractor, and only talks about Gradle when there is a Gradle build. Hermetic: cdxgen/git scripted, HTTP recorded.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import type { CommandRunner, HttpClient } from '@cvecatcher/contracts';
import { scan, type ScanOptions } from '../src/scan.js';
import { renderMarkdown } from '../src/report.js';

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const REV = '0123456789abcdef0123456789abcdef01234567';

class FakeHttp implements HttpClient {
  readonly calls: string[] = [];
  async request(req: Parameters<HttpClient['request']>[0]) {
    this.calls.push(req.url);
    const body = req.url === KEV_URL
      ? JSON.stringify({ dateReleased: '2026-11-27T00:00:00.000Z', vulnerabilities: [] })
      : req.url === EPSS_URL ? gzipSync('#model_version:v1,score_date:2026-11-27T00:00:00Z\ncve,epss,percentile\n') : undefined;
    if (body === undefined) return { status: 404, headers: {}, body: new Uint8Array() };
    return { status: 200, headers: {}, body: typeof body === 'string' ? new TextEncoder().encode(body) : body };
  }
}

/** cdxgen: optionally crash once in an extractor (shape of immich's crash, in a type we do not exclude), then write a BOM. */
function tools(checkout: string, crashFirst = false): CommandRunner & { cdxgenArgs: string[][] } {
  const cdxgenArgs: string[][] = [];
  const comp = (type: string, ns: string, name: string, version: string, src: string) => ({
    type: 'library', name, version, group: ns, 'bom-ref': `pkg:${type}/${ns}/${name}@${version}`, purl: `pkg:${type}/${ns}/${name}@${version}`,
    properties: [{ name: 'SrcFile', value: join(checkout, src) }],
  });
  return {
    cdxgenArgs,
    async run(cmd) {
      if (cmd.bin === 'git') return { exitCode: 0, stdout: `${REV}\n`, stderr: '' };
      if (cmd.bin === 'cdxgen') {
        cdxgenArgs.push(cmd.args);
        if (crashFirst && cdxgenArgs.length === 1) {
          return {
            exitCode: 1, stdout: '',
            stderr: `TypeError: Cannot read properties of undefined (reading 'trim')\n    at parsePyLockData (file:///opt/cdxgen/lib/helpers/utils.js:9452:23)\n    at createPythonBom (file:///opt/cdxgen/lib/cli/index.js:5189:26)\n    at async createMultiXBom (file:///opt/cdxgen/lib/cli/index.js:10250:17)\n`,
          };
        }
        const out = cmd.args[cmd.args.indexOf('--output') + 1]!;
        await writeFile(out, JSON.stringify({
          bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
          metadata: { component: { type: 'application', name: 'demo', 'bom-ref': 'root' }, tools: { components: [{ name: 'cdxgen', version: '12.9.2' }] } },
          components: [comp('github', 'actions', 'checkout', 'v4', '.github/workflows/ci.yml'), comp('clojars', 'medley', 'medley', '1.4.0', 'other/deps.edn')],
        }));
        return { exitCode: 0, stdout: '', stderr: '' };
      }
      throw new Error(`unexpected command ${cmd.bin}`);
    },
  };
}

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});

async function checkout(files: Record<string, string>) {
  const root = await mkdtemp(join(tmpdir(), 'vc-cli-gaps-'));
  dirs.push(root);
  const repo = join(root, 'repo');
  for (const [rel, content] of Object.entries({ 'package.json': '{"name":"demo"}', ...files })) {
    await mkdir(dirname(join(repo, rel)), { recursive: true });
    await writeFile(join(repo, rel), content);
  }
  return { repo, dbDir: join(root, 'advdb') };
}

function options(ws: { repo: string; dbDir: string }, runner: CommandRunner, log: string[]): ScanOptions {
  return {
    path: ws.repo, name: 'acme/demo', dbDir: ws.dbDir, internetFacing: false, environment: 'prod', checkFixes: false,
    refreshEnrichment: false, exclude: [], resolveTransitive: true, log: (m) => log.push(m),
    deps: { http: new FakeHttp(), runner, now: () => new Date('2026-11-28T12:00:00.000Z'), cdxgenSandbox: false },
  };
}

const RENV = JSON.stringify({ R: { Version: '4.4.1' }, Packages: { cli: { Package: 'cli', Version: '3.6.3' }, glue: { Package: 'glue', Version: '1.8.0' }, rlang: { Package: 'rlang', Version: '1.1.4' } } });
const PODFILE_LOCK = 'PODS:\n  - Flutter (1.0.0)\n  - bonsoir_darwin (0.0.1):\n    - Flutter\n    - FlutterMacOS\n\nDEPENDENCIES:\n  - Flutter (from `Flutter`)\n\nCOCOAPODS: 1.16.2\n';

describe('cvecatcher scan: no crashes, no silent gaps', () => {
  it('names unread manifests in coverage gaps and the report, per purl type, without a Gradle line on a Gradle-free repo', async () => {
    const ws = await checkout({
      'build.sbt': 'libraryDependencies += "org.typelevel" %% "cats-core" % "2.12.0"\n',
      'r/renv.lock': RENV,
      'mobile/ios/Podfile.lock': PODFILE_LOCK,
      'other/deps.edn': '{:deps {medley/medley {:mvn/version "1.4.0"}}}',
    });
    const log: string[] = [];
    // Transitive resolution off: this test is about naming what was not read (WP-48's resolvers are tested apart).
    const r = await scan({ ...options(ws, tools(ws.repo), log), resolveTransitive: false });
    expect(r.coverageGaps).toEqual([
      'Clojure: 1 deps.edn/project.clj file(s) (other/deps.edn) not inventoried (clojure/lein are never run and transitive resolution is off)',
      'mobile/ios/Podfile.lock: CocoaPods pods are not inventoried yet (2 entries)',
      'sbt build (repository root): not inventoried (sbt is never run and transitive resolution is off)',
      '1 pkg:clojars components (Clojure, Clojars) were not checked: no advisory source for this package type yet',
      '1 pkg:github components (GitHub Actions) were not checked: no advisory source for this package type yet',
      // renv.lock is read since Wave 5; this test's fake server has no CRAN dump, which is named, not fatal.
      '3 CRAN components were not checked: the OSV CRAN advisory dump could not be read (osv-bulk: GET https://osv-vulnerabilities.storage.googleapis.com/CRAN/all.zip -> HTTP 404)',
    ]);
    // deps.edn produced a (clojars) component, so it is not reported as unread.
    expect(r.coverageGaps.join('\n')).not.toContain('deps.edn:');
    expect(log.join('\n')).not.toMatch(/Gradle/);
    expect(log).toContain('  coverage gap: sbt build (repository root): not inventoried (sbt is never run and transitive resolution is off)');
    expect(renderMarkdown(r)).toContain('- 3 CRAN components were not checked: the OSV CRAN advisory dump could not be read');
  }, 60_000);

  it('a crashing cdxgen extractor costs that project type only: retried without it, named as a gap', async () => {
    const ws = await checkout({ 'mobile/ios/Podfile.lock': PODFILE_LOCK, 'ml/pyproject.toml': '[project]\nname = "ml"\n' });
    const runner = tools(ws.repo, true);
    // Python is reader-first by default (never sent to cdxgen); the retry path is exercised on the cdxgen inventory.
    const r = await scan({ ...options(ws, runner, []), inventory: 'cdxgen' });
    expect(runner.cdxgenArgs).toHaveLength(2);
    expect(runner.cdxgenArgs[1]!.join(' ')).toContain('--exclude-type python');
    expect(runner.cdxgenArgs[0]!.join(' ')).not.toContain('--exclude-type python');
    expect(r.components).toBe(2);
    expect(r.coverageGaps).toContain('cdxgen failed on Python projects (exit code 1); they were excluded from this scan, so their dependencies come only from cvecatcher\'s own manifest readers or are missing');
    expect(r.coverageGaps).toContain('mobile/ios/Podfile.lock: CocoaPods pods are not inventoried yet (2 entries)');
  }, 60_000);

  it('prints the Gradle line only when a Gradle build without lockfile exists', async () => {
    const ws = await checkout({ 'settings.gradle': 'rootProject.name = "demo"\n', 'build.gradle': 'plugins { id "java" }\n' });
    const log: string[] = [];
    await scan(options(ws, tools(ws.repo), log));
    expect(log).toContain('  1 Gradle build(s) without lockfile: resolving transitive dependencies via deps.dev (public coordinates only; --no-resolve-transitive to disable)');
  }, 60_000);
});
