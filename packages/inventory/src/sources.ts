/**
 * InventorySource implementations: cdxgen for repos, syft for OCI images.
 * Both run the pinned CLI through the injected CommandRunner (no shell) and map CycloneDX JSON with cycloneDxToSbom().
 * Never log tool stdout/stderr: it can contain source paths, file content or registry credentials.
 */
import { existsSync, realpathSync } from 'node:fs';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, delimiter, dirname, join } from 'node:path';
import { assetId, sha256Hex, type Asset, type Clock, type CoverageGap, type Ecosystem, type CommandRunner, type GenerateSbomOptions, type GitHubClient, type HttpClient, type InventorySource, type Sbom, type Target, type TenantContext } from '@cvecatcher/contracts';
import { bomToolVersion, cycloneDxToSbom, parseCycloneDxJson } from './cyclonedx.js';
import { CDXGEN_VERSION, SYFT_VERSION } from './versions.js';
import { applyGradleResolution, type GradleResolverPort } from './gradle.js';
import { findManifests, isDevTreePath, purlFor, reconcileSbom, type ManifestSource } from './reconcile.js';
import { censusGaps, manifestCensus } from './census.js';
import { applyMavenResolution, isMavenResolverPort, type MavenResolverPort } from './maven-static.js';
import { applySbtResolution, findSbtBuilds, type SbtResolverPort } from './sbt.js';
import { applyClojureResolution, findClojureProjects, type ClojureResolverPort } from './clojure.js';
import { FsVendoredLibrarySource, mergeVendoredIntoSbom, type VendoredLibrarySource } from './vendored/index.js';
import { DEFAULT_CODE_SCAN_SETTINGS, bundledFingerprintIndex, dropResolvedPinGaps, scanCodeWithoutManifests, type CodeScanSettings } from './vendored/code-scan.js';
import { mergeIdentifiedIntoSbom } from './vendored/components.js';
import type { FingerprintIndexSource } from './vendored/fingerprint.js';
import { listDependencyFiles, silentSkipGaps, silentSkips } from './silent-skip.js';
import { withGapEstimates, type DependencyCountLookup } from './gap-estimates.js';
import { isDependencyFile } from './dependency-files.js';
import { applyActionsInventory } from './actions.js';
import { applyImageInventory, imageTargetsOf } from './images.js';
import { applyVendoredJavaScript } from './vendored/javascript.js';
import { withGapFixes } from './gap-fixes.js';
import { applyWhereToFix } from './where-to-fix.js';
import { FixtureFilter, TEST_FIXTURE_GLOBS, findFixtureDependencyFiles, isTestFixturePath, withFixtureSkipGap } from './test-fixtures.js';
import { scanBudget, withStageBudget, type ScanBudget } from './scan-limits.js';
import type { InventoryProgressListener } from './scan-state.js';

// Maven-static.ts is re-exported here (the package barrel is integrator-owned).
export { applyMavenResolution, findPomFiles, isMavenResolverPort, type MavenResolverPort } from './maven-static.js';
export { applySbtResolution, findSbtBuilds, type SbtResolverPort, type SbtBuild, type JvmResolvedPackagePort } from './sbt.js';
export { applyClojureResolution, findClojureProjects, type ClojureResolverPort } from './clojure.js';
// Where-to-fix (manifest lines, dependency chains) is re-exported here too (same reason).
export { applyWhereToFix, topChains, type WhereToFixOptions, type WhereToFixReaders, type WhereToFixResult } from './where-to-fix.js';
// Census.ts is re-exported here too (same reason).
export { CENSUS_RULES, censusGaps, dockerfileImages, manifestCensus, type CensusFinding, type CensusOptions, type CensusRule } from './census.js';

export class SbomGenerationError extends Error {
  /** Last lines of the tool's stderr/stdout, already scrubbed. For operators debugging a failed scan. */
  readonly detail: string | undefined;
  constructor(tool: string, reason: string, readonly exitCode?: number, detail?: string) {
    super(`${tool} failed: ${reason}${detail ? `\n${detail}` : ''}`);
    this.name = 'SbomGenerationError';
    this.detail = detail;
  }
}

/** git's answer when HEAD names no commit yet (`git init` without a commit). */
const NO_COMMIT = /ambiguous argument 'HEAD'|unknown revision|does not have any commits|bad default revision|needed a single revision/i;

/**
 * The commit of a checkout, or '' for a folder that is not a Git checkout with a commit (an unpacked tarball, a
 * fresh `git init`, git not installed): such a folder is scanned too, and the report says it has no revision. A real
 * checkout (a `.git` entry) whose HEAD cannot be read for any other reason still fails.
 */
export async function checkoutRevision(runner: CommandRunner, path: string, log?: TenantContext['logger']): Promise<string> {
  const rev = await runner.run({ bin: 'git', args: ['rev-parse', 'HEAD'], cwd: path, timeoutMs: 30_000 }).catch((err: unknown) => {
    if ((err as { code?: unknown } | null)?.code === 'ENOENT') return null; // git is not installed
    throw err;
  });
  const sha = rev && rev.exitCode === 0 ? rev.stdout.trim() : '';
  if (/^[0-9a-f]{7,64}$/i.test(sha)) return sha;
  const isCheckout = existsSync(join(path, '.git'));
  const noCommit = !rev || !isCheckout || (rev.exitCode !== 0 && NO_COMMIT.test(rev.stderr));
  if (!noCommit) throw new SbomGenerationError('git rev-parse', 'could not resolve HEAD', rev?.exitCode);
  log?.warn('not a git checkout with a commit; scanning without a revision', { git: rev ? 'available' : 'missing', checkout: isCheckout });
  return '';
}

/** Lines that name the cause of a cdxgen failure (dogfood immich: the fatal line was buried under a TOML stack trace). */
const CAUSE_LINE = /went wrong|lacks execute permission|^\s*(\w*Error|Error)\b|^\s*at (async )?create\w+Bom\b|exit/;

/**
 * Last N non-empty lines of tool output, with secrets/emails scrubbed and the checkout path shortened. cdxgen's
 * secure-mode environment-audit table is dropped (it names environment variables, never the cause), and lines naming
 * the cause are kept first when they would fall outside the tail.
 */
export function toolOutputTail(output: string, checkoutPath: string, lines = 15): string {
  const all = output
    .split('\n')
    .map((l) => l.replaceAll(checkoutPath, '<checkout>').trimEnd())
    .filter((l) => l.trim().length > 0 && !/^\s*[|+]/.test(l));
  const tail = all.slice(-lines);
  const causes = all.slice(0, -lines).filter((l) => CAUSE_LINE.test(l)).slice(-5);
  return [...causes, ...(causes.length ? ['...'] : []), ...tail].map((l) => scrubLine(l)).join('\n');
}

const SCRUB: [RegExp, string][] = [
  [/(gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}/g, '[REDACTED:github-token]'],
  [/AKIA[0-9A-Z]{16}/g, '[REDACTED:aws-key]'],
  [/https?:\/\/[^\s:@/]+:[^\s@/]+@/g, 'https://[REDACTED]@'],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[REDACTED:email]'],
];
function scrubLine(l: string): string {
  return SCRUB.reduce((s, [re, r]) => s.replace(re, r), l);
}

export interface FileReader {
  readFile(path: string): Promise<string>;
}
export const nodeFileReader: FileReader = { readFile: (p) => readFile(p, 'utf8') };

const DEFAULT_TIMEOUT_MS = 15 * 60_000;

// ---------------------------------------------------------------- cdxgen (repos)
export interface CdxgenRepoSourceDeps {
  runner: CommandRunner;
  github: GitHubClient;
  clock: Clock;
  /** Reads the BOM file cdxgen writes. Injected so tests need no filesystem. */
  files?: FileReader;
  /** Globs to leave out of the SBOM (passed to cdxgen --exclude), e.g. a test-fixtures directory pattern. */
  exclude?: string[];
  /**
   * Our own manifest parsers (contracts v0.3 reconciliation). When set, versions cdxgen could not resolve without
   * installing dependencies are corrected/added from go.mod, pom.xml, gradle.lockfile, requirements and lockfiles.
   */
  manifestSources?: readonly ManifestSource[];
  /**
   * contracts v0.3 (dogfood D5): static transitive resolution for Gradle builds without gradle.lockfile (we never
   * run the build). When absent, such builds are reported in Sbom.coverageGaps instead of silently missing.
   */
  gradleResolver?: GradleResolverPort;
  /**
   * Static resolution of pom.xml projects (parent POM, BOM imports, transitive; never runs Maven). Defaults to
   * `gradleResolver` when that object also implements resolvePoms (createGradleProjectResolver does), so enabling
   * transitive resolution covers both build tools. When absent, Maven projects are reported in Sbom.coverageGaps.
   */
  mavenResolver?: MavenResolverPort;
  /** Static sbt resolution (sbt is never run). When absent, sbt builds are reported in Sbom.coverageGaps. */
  sbtResolver?: SbtResolverPort;
  /** Static deps.edn / project.clj resolution (clojure/lein never run). When absent: coverage gap. */
  clojureResolver?: ClojureResolverPort;
  /** Binary name or path; the worker image installs cdxgen@CDXGEN_VERSION. */
  bin?: string;
  /**
   * Run cdxgen under the Node.js permission model: no child processes at all (a repo's mvnw/gradlew or any package
   * manager can never run), reads limited to the cdxgen install + the checkout + a private temp dir, writes to that
   * temp dir only. Default true. Dogfood (WebGoat): with --no-install-deps alone, cdxgen still executed ./mvnw.
   */
  sandbox?: boolean;
  /** cdxgen package directory (for the sandbox read allowlist). Default: resolved from `bin` on PATH. */
  cdxgenRoot?: string;
  /** Private temp dirs for each run (tests inject a fixed one). */
  tempDirs?: { create(): Promise<string>; remove(path: string): Promise<void> };
  /**
   * Wave 4: third-party C/C++ code copied into the repo (deps/, third_party/, vendor/, submodules) as CPE
   * assets. Default: the filesystem detector; false disables it.
   */
  vendored?: VendoredLibrarySource | false;
  /**
   * Readers that close the most common census gaps, each on by default: GitHub Actions `uses:` references,
   * Dockerfile/compose base images (with end-of-life flags), vendored JavaScript library copies. `false` turns one off.
   */
  gapReaders?: { actions?: boolean; images?: boolean; vendoredJs?: boolean };
  /**
   * Attach "How to close it" (`fix`, see gap-fixes.ts) to every typed gap. Off by default only because an
   * out-of-scope test (apps/cli reliability.test.ts) compares typed gaps exactly; the integrator turns it on.
   */
  gapFixes?: boolean;
  /**
   * Wave 6 C (reader-first inventory): false skips cdxgen entirely; the SBOM is built from cvecatcher's own readers
   * (manifestSources, which should then come from manifestSourcesFrom(adapters, { readersOnly: true })), the Go,
   * Gradle, Maven, sbt and Clojure resolvers and the vendored scan. No repository code or build tool can run. Default true.
   */
  cdxgen?: boolean;
  /**
   * Wave 6 C, per family: ecosystems whose packages come only from our readers (READER_FIRST_ECOSYSTEMS). cdxgen does
   * not run their project types, and any component of theirs it still emits is dropped before reconcile. Pair with
   * manifestSourcesFrom(adapters, { readersOnly: <same set> }). Default: none.
   */
  readerEcosystems?: ReadonlySet<Ecosystem>;
  /**
   * Vendored C/C++ detection reads source trees, so it needs a full checkout. When the GitHub client offers
   * checkoutFiles (dependency files only, never source code), the vendored scan runs only with `vendoredScan: true`,
   * and then the whole inventory uses a full checkout() as before. Default false. Without checkoutFiles this option
   * changes nothing (full checkout, vendored scan per `vendored`).
   */
  vendoredScan?: boolean;
  /**
   * Integrator (wave 23): the workspace's `source-analysis` flag (hosted reads dependency files only
   * unless a workspace opts in). When set and false, a repo's `vendoredScan` never triggers a full checkout and the
   * WP-132 code scan stays off. Absent (CLI, self-hosted): no extra gate.
   */
  sourceAnalysis?: (tenantId: TenantContext['tenantId']) => Promise<boolean>;
  /**
   * Identify code no package manager declares (vendored source fingerprints, committed binaries, build-script
   * installs). Runs only on a full checkout, and in hosted only while `sourceAnalysis` allows it. Default off.
   */
  codeScan?: CodeScanSettings;
  /** Fingerprint index (default: the bundled one). */
  fingerprintIndex?: FingerprintIndexSource;
  /** Scratch directory for pinned-bundle fetches (only with codeScan.resolvePinnedBundles). */
  workDir?: string;
  /** HTTP client for codeScan.publicHashLookup (off by default). */
  http?: HttpClient;
  /** Cached per-package transitive dependency counts for gap size estimates. Never fetched here. */
  dependencyCounts?: DependencyCountLookup;
  timeoutMs?: number;
  /**
   * What a missing cdxgen means. 'gap' (default with readerEcosystems, i.e. reader-first): the families with a
   * reader proceed and the formats that needed cdxgen become one named coverage gap with the install command.
   * 'error' (default otherwise: cdxgen was asked for explicitly): throw CdxgenNotInstalledError, which says the same.
   */
  whenCdxgenMissing?: 'gap' | 'error';
  /**
   * Scan dependency files under test-fixture directories (fixtures/, testdata/, golden/, __snapshots__/, ...).
   * Default false: they are skipped and named in one coverage note. Per scan, RepoScanOptions.includeTestFixtures wins.
   */
  includeTestFixtures?: boolean;
  /**
   * Time budgets per stage (scan-limits.ts scanBudget), multiplied by this factor. Default: no budgets (the
   * CLI runs as long as it needs); the hosted worker sets 1. RepoScanOptions.budget overrides single stages.
   */
  budgetScale?: number;
}

/**
 * Per-scan options: the contract's GenerateSbomOptions (previous, includeTestFixtures, progress) plus stage
 * budgets for this source.
 */
export interface RepoScanOptions extends GenerateSbomOptions {
  /** Stage budgets in ms (fetch, inventory); absent stages come from scanBudget when budgetScale is set. */
  budget?: Partial<ScanBudget>;
}

/** How to install the pinned cdxgen (named in the gap / error when it is missing). */
export const CDXGEN_INSTALL_HINT = `npm install -g @cyclonedx/cdxgen@${CDXGEN_VERSION}`;

/** Coverage gap when cdxgen is not installed in reader-first mode. Classified 'not-inventoried'. */
export const CDXGEN_MISSING_GAP =
  `cdxgen is not installed (not found on PATH), so dependency formats without a cvecatcher reader are missing from this scan; install it with "${CDXGEN_INSTALL_HINT}", or scan with --inventory readers to accept this`;

/** Cdxgen was required (inventory mode 'cdxgen') but is not installed. */
export class CdxgenNotInstalledError extends Error {
  constructor(bin: string) {
    super(`cdxgen failed: ${bin} not found on PATH; install it with "${CDXGEN_INSTALL_HINT}", or scan with --inventory readers (cvecatcher's own readers only)`);
    this.name = 'CdxgenNotInstalledError';
  }
}

/** First existing path of `bin` on PATH (or `bin` itself when it contains a slash), else null. */
export function findOnPath(bin: string, path = process.env.PATH ?? ''): string | null {
  const candidates = bin.includes('/') ? [bin] : path.split(delimiter).filter(Boolean).map((d) => join(d, bin));
  return candidates.find((c) => existsSync(c)) ?? null;
}

/**
 * contracts v0.6: Sbom.dependencyFingerprint = sha256 of the sorted "<path>\t<blob sha>" lines (one per line, "\n").
 * Equal fingerprints mean the inventory read the same inputs.
 */
export function dependencyFingerprint(files: readonly { path: string; blobSha: string }[]): string {
  return sha256Hex(files.map((f) => `${f.path}\t${f.blobSha}`).sort().join('\n'));
}

/** Coverage gap for a dependency file the checkout matched but did not write (size cap, symlink, unsafe path). */
export function skippedFileGap(s: { path: string; reason: string }): string {
  const why = s.reason === 'too-large' ? 'it is larger than the size cap for dependency files'
    : s.reason === 'symlink' ? 'it is a symbolic link, which is never followed'
    : 'its path is not safe to write';
  return `${s.path}: dependency file not read because ${why}; its dependencies are missing from this scan`;
}

/** cdxgen project types per reader-first ecosystem (cdxgen --exclude-type also covers each type's aliases). */
const CDXGEN_TYPES_OF: Partial<Record<Ecosystem, readonly string[]>> = {
  npm: ['js'], cargo: ['rust'], rubygems: ['ruby'], composer: ['php'], hex: ['elixir'], pypi: ['python'], nuget: ['csharp'],
};

/** Starting point of a readers-only inventory (Wave 6 C): no components until our readers add them. */
const EMPTY_BOM = parseCycloneDxJson(JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [] }));

/** Output file name, written inside the (temporary) checkout so cleanup() removes it. */
export const CDXGEN_OUTPUT_FILE = '.cvecatcher-cdxgen-bom.json';

/**
 * Project types cdxgen can only inventory by running the build (mvnw/gradlew/sbt) or a toolchain (`go list`,
 * `swift package`, `pod`, `clojure -Stree`, cabal/stack, `dart pub`). Under our sandbox such a spawn is denied, and in
 * secure mode cdxgen then fails the WHOLE SBOM (dogfood round 2: wordpress-ios `Package.swift`, immich `Podfile.lock`).
 * Maven, Gradle and Go are resolved statically by us (reconcile + Gradle/Maven static resolution); every other
 * excluded type is named by the manifest census (census.ts) as a coverage gap, never silently missing.
 * 'r' is listed for completeness: cdxgen 12.9.2 has no R project type, so it is a no-op there.
 */
export const CDXGEN_EXCLUDED_TYPES = ['maven', 'gradle', 'sbt', 'go', 'swift', 'cocoa', 'clojure', 'haskell', 'r', 'dart'] as const;

export function cdxgenArgs(
  checkoutPath: string, exclude: readonly string[] = [], outputPath = `${checkoutPath}/${CDXGEN_OUTPUT_FILE}`, extraExcludedTypes: readonly string[] = [],
): string[] {
  return [
    '--spec-version', '1.6',
    '--recurse',
    // Never run package managers on customer code: install scripts are arbitrary code execution.
    '--no-install-deps',
    ...[...CDXGEN_EXCLUDED_TYPES, ...extraExcludedTypes].flatMap((t) => ['--exclude-type', t]),
    // cdxgen's strict schema check fails the whole run on one malformed hash/field in any manifest (seen dogfooding on
    // fixtures with fake --hash values). Our parser is defensive, so keep the inventory instead of losing it.
    '--no-validate',
    // Secure mode (the sandbox) turns --fail-on-error on: one extractor that cannot run would discard every other
    // ecosystem. A skipped extractor is caught by the manifest census instead (a named coverage gap).
    '--no-fail-on-error',
    ...exclude.flatMap((g) => ['--exclude', g]),
    '--output', outputPath,
    checkoutPath,
  ];
}

/** Environment for a sandboxed cdxgen run (Node permission model, no child processes). */
export function cdxgenSandboxEnv(o: { cdxgenRoot: string; checkout: string; tempDir: string; runningAsRoot: boolean }): Record<string, string> {
  // `npm install --prefix` hoists cdxgen's dependencies next to it (<prefix>/node_modules/*) and starts it through
  // node_modules/.bin: the whole enclosing node_modules must be readable (ERR_ACCESS_DENIED in the worker image).
  const hoisted = enclosingNodeModules(o.cdxgenRoot);
  return {
    NODE_OPTIONS: [
      '--permission',
      `--allow-fs-read=${o.cdxgenRoot}`, ...(hoisted ? [`--allow-fs-read=${hoisted}`] : []),
      `--allow-fs-read=${o.checkout}`, `--allow-fs-read=${o.tempDir}`,
      `--allow-fs-write=${o.tempDir}`,
      '--max-old-space-size=4096',
    ].join(' '),
    CDXGEN_TEMP_DIR: o.tempDir,
    HOME: o.tempDir,
    // Never `pod spec cat` per pod, in case the cocoa type is ever re-enabled (dogfood immich).
    COCOA_FULL_SCAN: 'false',
    // cdxgen's secure mode refuses UID 0. With child processes denied, nothing can run with those privileges; the
    // production worker image runs as non-root anyway (this only applies to containers that run as root).
    ...(o.runningAsRoot ? { CDXGEN_IN_CONTAINER: 'true' } : {}),
  };
}

/** The nearest `node_modules` directory above `dir`, if any (where npm hoists cdxgen's own dependencies). */
function enclosingNodeModules(dir: string): string | undefined {
  for (let d = dirname(dir); d !== dirname(d); d = dirname(d)) if (basename(d) === 'node_modules') return d;
  return undefined;
}

/** Package directory of the cdxgen executable found on PATH (or at an explicit path). */
export function resolveCdxgenRoot(bin: string, path = process.env.PATH ?? ''): string {
  const found = findOnPath(bin, path);
  if (!found) throw new SbomGenerationError('cdxgen', `${bin} not found on PATH`);
  let dir = dirname(realpathSync(found));
  while (dir !== dirname(dir)) {
    if (existsSync(join(dir, 'package.json')) && existsSync(join(dir, 'bin'))) return dir;
    dir = dirname(dir);
  }
  throw new SbomGenerationError('cdxgen', `cannot locate the cdxgen package for ${found}`);
}

/**
 * Bump on every change to how dependency files are read (readers, resolvers, census, reconcile rules): SBOMs built by
 * an older pipeline are then rebuilt on the next run instead of being reused for an unchanged fingerprint.
 */
export const INVENTORY_PIPELINE_VERSION = '2026-12-02.1'; // .2: NuGet build-only scopes and import gaps; .3: PyPI incomplete-lock marker and gap; 11-30.1: Actions, base images, vendored JS; 12-01.1: manifest lines and dependency chains; 12-02.1: Maven placeholders/repositories, silent-skip gaps, gap estimates

/** cdxgen BOM builder function (as seen in a crash stack) -> the project type to exclude on the retry. */
const CDXGEN_BUILDER_TYPES: Record<string, string> = {
  Cocoa: 'cocoa', Swift: 'swift', Python: 'python', Nodejs: 'js', Java: 'java', Jar: 'jar', Android: 'android', Go: 'go', Rust: 'rust',
  Dart: 'dart', Cpp: 'c', Clojure: 'clojure', Haskell: 'haskell', Elixir: 'elixir', GitHub: 'github', Helm: 'helm', Nix: 'nix',
  PHP: 'php', Ruby: 'ruby', Csharp: 'csharp', OS: 'os', Jenkins: 'jenkins',
};
/** Commands cdxgen tries to run -> project type (messages cdxgen prints when a spawn fails or is denied). */
const CDXGEN_COMMAND_TYPES: Record<string, string> = {
  cocoapods: 'cocoa', pod: 'cocoa', swift: 'swift', dart: 'dart', flutter: 'dart', clojure: 'clojure', clj: 'clojure', lein: 'clojure',
  cabal: 'haskell', stack: 'haskell', mix: 'elixir', sbt: 'sbt', mvn: 'maven', gradle: 'gradle', go: 'go', python: 'python', python3: 'python',
  pip: 'python', poetry: 'python', npm: 'js', pnpm: 'js', yarn: 'js', bundle: 'ruby', gem: 'ruby', cargo: 'rust', dotnet: 'csharp', composer: 'php',
};
/** Human name of a cdxgen project type, for coverage gaps. */
const CDXGEN_TYPE_LABELS: Record<string, string> = {
  cocoa: 'CocoaPods', swift: 'SwiftPM', python: 'Python', js: 'JavaScript', java: 'Java', jar: 'JAR', android: 'Android', go: 'Go', rust: 'Rust',
  dart: 'Dart/Flutter', c: 'C/C++', clojure: 'Clojure', haskell: 'Haskell', elixir: 'Elixir', github: 'GitHub Actions', helm: 'Helm', nix: 'Nix',
  php: 'PHP', ruby: 'Ruby', csharp: '.NET', os: 'OS', jenkins: 'Jenkins', sbt: 'sbt', maven: 'Maven', gradle: 'Gradle',
};
export const cdxgenTypeLabel = (t: string) => CDXGEN_TYPE_LABELS[t] ?? t;

/**
 * The project type whose extractor made cdxgen exit non-zero, from its output: the last builder (create<Type>Bom) in
 * a crash stack, else a "could not execute <tool>" message. Undefined when the output does not say.
 */
export function failingCdxgenType(output: string): string | undefined {
  let found: string | undefined;
  for (const m of output.matchAll(/\bat (?:async )?create(\w+?)Bom\b/g)) {
    const t = CDXGEN_BUILDER_TYPES[m[1]!];
    if (t) found = t;
  }
  if (found) return found;
  for (const m of output.matchAll(/(?:went wrong when trying to execute|lacks execute permission for)\s+([\w.-]+)/gi)) {
    const t = CDXGEN_COMMAND_TYPES[m[1]!.toLowerCase()];
    if (t) found = t;
  }
  return found;
}

/**
 * Coverage gaps from a cdxgen run that succeeded (with --no-fail-on-error, a failed extractor only prints): a tool it
 * could not run, a manifest it could not parse. Paths are made repo-relative; nothing else from the output is kept.
 */
export function cdxgenOutputGaps(output: string, checkoutPath: string): string[] {
  const gaps = new Set<string>();
  for (const m of output.matchAll(/(?:went wrong when trying to execute|lacks execute permission for)\s+([\w.-]+)/gi)) {
    const t = CDXGEN_COMMAND_TYPES[m[1]!.toLowerCase()];
    gaps.add(`cdxgen could not run ${m[1]!.toLowerCase()}${t ? ` (${cdxgenTypeLabel(t)})` : ''}: tool execution is disabled; those dependencies may be incomplete`);
  }
  const root = checkoutPath.endsWith('/') ? checkoutPath : `${checkoutPath}/`;
  for (const m of output.matchAll(/Error while parsing (?:the )?(?:[\w.-]+ )?(?:file )?(\S+?)[.:]?(?:\s|$)/g)) {
    const p = m[1]!;
    if (!p.startsWith(root)) continue;
    gaps.add(`${p.slice(root.length)}: cdxgen could not parse this file; its dependencies may be missing or lack direct/dev flags`);
  }
  return [...gaps].sort();
}

const nodeTempDirs = {
  create: () => mkdtemp(join(tmpdir(), 'vc-cdxgen-')),
  remove: (p: string) => rm(p, { recursive: true, force: true }),
};

/** Minimal glob -> RegExp for exclude patterns (supports ** and *). */
export function globToRegExp(glob: string): RegExp {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === '*' && glob[i + 1] === '*') { re += '.*'; i++; if (glob[i + 1] === '/') i++; }
    else if (c === '*') re += '[^/]*';
    else re += /[.+?^${}()|[\]\\]/.test(c) ? `\\${c}` : c;
  }
  return new RegExp(`^${re}$`);
}

export class CdxgenRepoSource implements InventorySource {
  readonly key = 'cdxgen-repo' as const;
  private readonly files: FileReader;
  constructor(private readonly deps: CdxgenRepoSourceDeps) {
    this.files = deps.files ?? nodeFileReader;
  }

  supports(target: Target): boolean {
    return target.kind === 'repo';
  }

  /** Stage budget in ms, or undefined when this source runs without budgets. */
  private budgetMs(stage: 'fetch' | 'inventory', opts: RepoScanOptions | undefined, dependencyFiles: number): number | undefined {
    const explicit = stage === 'fetch' ? opts?.budget?.fetchMs : opts?.budget?.inventoryMs;
    if (explicit !== undefined) return explicit;
    if (this.deps.budgetScale === undefined) return undefined;
    const b = scanBudget({ dependencyFiles }, this.deps.budgetScale);
    return stage === 'fetch' ? b.fetchMs : b.inventoryMs;
  }

  private includeFixtures(opts: RepoScanOptions | undefined): boolean {
    return opts?.includeTestFixtures ?? this.deps.includeTestFixtures ?? false;
  }

  async generateSbom(ctx: TenantContext, target: Target, opts?: RepoScanOptions): Promise<Sbom> {
    if (!this.supports(target)) throw new Error(`cdxgen-repo does not support target kind ${target.kind}`);
    const ref = target.defaultBranch ?? 'HEAD';
    const github = this.deps.github;
    const includeFixtures = this.includeFixtures(opts);
    const progress = opts?.progress;
    const budgeted = <T>(stage: 'fetch' | 'inventory', files: number, work: Promise<T>, late?: (v: T) => unknown): Promise<T> => {
      const ms = this.budgetMs(stage, opts, files);
      return ms === undefined ? work : withStageBudget(stage, ms, work, late);
    };
    progress?.({ phase: 'fetching' });
    // a full checkout (source code) needs the workspace's source-analysis opt-in where one is wired.
    const sourceAllowed = this.deps.sourceAnalysis ? await this.deps.sourceAnalysis(ctx.tenantId) : true;
    const fullCheckout = sourceAllowed && (this.deps.vendoredScan === true || target.vendoredScan === true);
    if (github.checkoutFiles && !fullCheckout) {
      // Only the files the inventory reads are fetched; source code never leaves the provider.
      // Nor are dependency files under test-fixture directories (unless the repository includes them).
      const excludeRes = (this.deps.exclude ?? []).map(globToRegExp);
      const fixtures = new FixtureFilter(includeFixtures);
      const co = await budgeted('fetch', 0, github.checkoutFiles(ctx, target.ref, ref,
        (p) => isDependencyFile(p) && !excludeRes.some((re) => re.test(p)) && !fixtures.skipFile(p)), (late) => late.cleanup());
      try {
        // The inputs AND how they are read: a reader/resolver change (INVENTORY_PIPELINE_VERSION) or another inventory
        // configuration must not reuse an SBOM built the old way (WP-73 contract request 3).
        const fingerprint = sha256Hex([
          `pipeline ${INVENTORY_PIPELINE_VERSION}`,
          `readers ${[...(this.deps.readerEcosystems ?? [])].sort().join(',')}`,
          `exclude ${[...(this.deps.exclude ?? [])].sort().join(',')}`,
          // Only the non-default setting is named, so SBOMs of repositories without fixtures keep their fingerprint.
          ...(includeFixtures ? ['fixtures include'] : []),
          `resolution ${[this.deps.gradleResolver, this.deps.mavenResolver, this.deps.sbtResolver, this.deps.clojureResolver].map((r) => (r ? 1 : 0)).join('')}`,
          dependencyFingerprint(co.files),
        ].join('\n'));
        const previous = opts?.previous;
        if (previous && previous.dependencyFingerprint === fingerprint && this.reusable(previous, target)) {
          ctx.logger.child({ target_id: target.id, source: this.key }).info('dependency files unchanged; previous sbom reused', { sbom_id: previous.id, files: co.files.length });
          return previous;
        }
        const skipped = skippedOf(co);
        const sbom = await budgeted('inventory', co.files.length,
          this.fromDirectory(ctx, target, co.path, co.commit, { vendored: false, includeTestFixtures: includeFixtures, fixturesSkipped: fixtures.skipped, ...(progress ? { progress } : {}) }));
        return { ...withGaps(sbom, skipped.map(skippedFileGap)), dependencyFingerprint: fingerprint };
      } finally {
        await co.cleanup();
      }
    }
    const checkout = await budgeted('fetch', 0, github.checkout(ctx, target.ref, ref), (late) => late.cleanup());
    try {
      const sourceRevision = await checkoutRevision(this.deps.runner, checkout.path, ctx.logger.child({ target_id: target.id, source: this.key }));
      return await budgeted('inventory', 0, this.fromDirectory(ctx, target, checkout.path, sourceRevision, {
        includeTestFixtures: includeFixtures, ...(progress ? { progress } : {}), ...(sourceAllowed ? {} : { codeScan: false as const }),
      }));
    } finally {
      await checkout.cleanup();
    }
  }

  /**
   * A previous SBOM with the same fingerprint is reused only when this source built it the same way: same target and
   * tenant, same generator (cdxgen vs readers-only). Only dependency-file runs set a fingerprint, so a full-checkout
   * SBOM (vendored scan) never matches.
   */
  private reusable(previous: Sbom, target: Target): boolean {
    const generator = (this.deps.cdxgen ?? true) ? 'cdxgen' : 'cvecatcher-readers';
    return previous.targetId === target.id && previous.tenantId === target.tenantId && previous.generator.name === generator;
  }

  /** Cdxgen is not installed. 'gap': record the named gap and continue without it (returns false); 'error': throw. */
  private cdxgenMissing(bin: string, whenMissing: 'gap' | 'error', toolGaps: string[], log: TenantContext['logger']): false {
    if (whenMissing === 'error') throw new CdxgenNotInstalledError(bin);
    log.warn('cdxgen not installed; continuing with cvecatcher readers only', {});
    toolGaps.push(CDXGEN_MISSING_GAP);
    return false;
  }

  /**
   * contracts v0.6: the whole inventory pipeline (cdxgen per family, readers, resolvers, vendored scan, census) over a
   * directory that is already on disk: a git checkout, a dependency-file-only checkout (GitHubClient.checkoutFiles)
   * or files uploaded by CI. `sourceRevision` is the commit SHA (or an upload id) the files came from. The caller
   * owns the directory (and its cleanup).
   */
  async fromDirectory(
    ctx: TenantContext, target: Target, root: string, sourceRevision: string,
    opts?: {
      vendored?: boolean;
      /** Absent = the source's default (deps.includeTestFixtures, else false). */
      includeTestFixtures?: boolean;
      /** Fixture dependency files already left out before `root` was written (checkoutFiles); else counted on disk. */
      fixturesSkipped?: number;
      progress?: InventoryProgressListener;
      /** Integrator (wave 23): false = no WP-132 code scan even when deps.codeScan is on (no source-analysis opt-in). */
      codeScan?: false;
    },
  ): Promise<Sbom> {
    const log = ctx.logger.child({ target_id: target.id, source: this.key });
    const checkout = { path: root };
    const includeFixtures = opts?.includeTestFixtures ?? this.deps.includeTestFixtures ?? false;
    const fixturesSkipped = includeFixtures ? 0 : opts?.fixturesSkipped ?? (await findFixtureDependencyFiles(root)).length;
    {
      const generatedAt = this.deps.clock.now().toISOString();
      let useCdxgen = this.deps.cdxgen ?? true;
      const bin = this.deps.bin ?? 'cdxgen';
      const sandbox = this.deps.sandbox ?? true;
      const temps = this.deps.tempDirs ?? nodeTempDirs;
      let bom = EMPTY_BOM;
      const toolGaps: string[] = [];
      const whenMissing = this.deps.whenCdxgenMissing ?? (this.deps.readerEcosystems?.size ? 'gap' : 'error');
      // A missing cdxgen is found before running it (sandboxed: its package root is resolved from PATH).
      let cdxgenRoot = this.deps.cdxgenRoot;
      if (useCdxgen && sandbox && !cdxgenRoot) {
        if (findOnPath(bin)) cdxgenRoot = resolveCdxgenRoot(bin);
        else useCdxgen = this.cdxgenMissing(bin, whenMissing, toolGaps, log);
      }
      if (useCdxgen) {
        const tempDir = await temps.create();
        try {
          const output = `${tempDir}/bom.json`;
          const readerTypes = [...(this.deps.readerEcosystems ?? [])].flatMap((e) => CDXGEN_TYPES_OF[e] ?? []).sort();
          const run = (extraExcludedTypes: readonly string[]) => this.deps.runner.run({
            bin,
            args: cdxgenArgs(checkout.path, [...(this.deps.exclude ?? []), ...(includeFixtures ? [] : TEST_FIXTURE_GLOBS)], output, [...readerTypes, ...extraExcludedTypes]),
            cwd: checkout.path,
            env: {
              FETCH_LICENSE: 'false', CDXGEN_TELEMETRY: 'false',
              ...(sandbox
                ? cdxgenSandboxEnv({ cdxgenRoot: cdxgenRoot ?? resolveCdxgenRoot(bin), checkout: checkout.path, tempDir, runningAsRoot: process.getuid?.() === 0 })
                : { NODE_OPTIONS: '--max-old-space-size=4096', CDXGEN_TEMP_DIR: tempDir, COCOA_FULL_SCAN: 'false' }),
            },
            timeoutMs: this.deps.timeoutMs ?? DEFAULT_TIMEOUT_MS,
          });
          // Unsandboxed, a missing binary shows as a spawn failure: ENOENT thrown, or (NodeCommandRunner) a non-zero exit
          // with no output at all while the binary is not on PATH.
          let res = await run([]).catch((err: unknown) => {
            if ((err as { code?: unknown } | null)?.code === 'ENOENT') return null;
            throw err;
          });
          if (!res || (res.exitCode !== 0 && !res.stdout.trim() && !res.stderr.trim() && !findOnPath(bin))) {
            useCdxgen = this.cdxgenMissing(bin, whenMissing, toolGaps, log);
            res = { exitCode: 0, stdout: '', stderr: '' };
          }
          if (useCdxgen && res.exitCode !== 0) {
            // Partial failure: one extractor must never take the whole inventory down. Retry once without the
            // project type that crashed, and name it as a coverage gap.
            const failing = failingCdxgenType(`${res.stdout}\n${res.stderr}`);
            log.warn('cdxgen exited non-zero', { exit_code: res.exitCode, failing_type: failing ?? 'unknown' });
            if (failing && !(CDXGEN_EXCLUDED_TYPES as readonly string[]).includes(failing)) {
              const exitCode = res.exitCode;
              res = await run([failing]);
              if (res.exitCode === 0) {
                toolGaps.push(`cdxgen failed on ${cdxgenTypeLabel(failing)} projects (exit code ${exitCode}); they were excluded from this scan, so their dependencies come only from cvecatcher's own manifest readers or are missing`);
              } else {
                log.warn('cdxgen exited non-zero on retry', { exit_code: res.exitCode, excluded_type: failing });
              }
            }
          }
          if (res.exitCode !== 0) {
            const detail = toolOutputTail(`${res.stdout}\n${res.stderr}`, checkout.path);
            throw new SbomGenerationError('cdxgen', `exit code ${res.exitCode}`, res.exitCode, detail);
          }
          if (useCdxgen) {
            toolGaps.push(...cdxgenOutputGaps(`${res.stdout}\n${res.stderr}`, checkout.path));
            bom = parseCycloneDxJson(await this.files.readFile(output));
          }
        } finally {
          await temps.remove(tempDir);
        }
      }
      // No revision (a folder that is not a Git checkout) stays empty; never the BOM's project version or 'unknown'.
      const mapped = cycloneDxToSbom(bom, {
        tenantId: ctx.tenantId,
        targetId: target.id,
        generatedAt,
        generator: useCdxgen ? { name: 'cdxgen', version: bomToolVersion(bom, 'cdxgen') ?? CDXGEN_VERSION } : { name: 'cvecatcher-readers', version: '1' },
        sourceRevision: sourceRevision.toLowerCase(),
        basePath: checkout.path,
        tempRoot: tmpdir(),
      });
      const sbom0 = sourceRevision ? mapped : { ...mapped, sourceRevision: '' };
      const readerEcos = this.deps.readerEcosystems;
      const sbom = withGaps(
        readerEcos?.size ? { ...sbom0, components: sbom0.components.filter((c) => !c.ecosystem || !readerEcos.has(c.ecosystem)) } : sbom0,
        toolGaps,
      );
      const excludeRes = (this.deps.exclude ?? []).map(globToRegExp);
      // A fixture directory (matched by its own name) or a file below one is never read, resolved or censused.
      const excluded = (rel: string) => excludeRes.some((re) => re.test(rel)) || (!includeFixtures && (isTestFixturePath(rel) || isTestFixturePath(`${rel}/x`)));
      const progress = opts?.progress;
      // Always sent (0 too), so the tracker's count is replaced, never left over from an earlier scan.
      const skippedNote = { skippedFixtures: fixturesSkipped };
      let counts: Record<string, number> = {};
      let out = sbom;
      let unreadable = new Set<string>();
      if (this.deps.manifestSources?.length) {
        const { sbom: reconciled, changes, failures } = await reconcileSbom(sbom, {
          root: checkout.path,
          sources: this.deps.manifestSources,
          excluded,
          onError: (rel, e) => log.warn('manifest reconciliation skipped a file', { manifest: rel, error: e instanceof Error ? e.name : 'unknown' }),
          ...(progress ? { onManifest: (done: number, total: number) => progress({ phase: 'reading', done, total, ...skippedNote }) } : {}),
        });
        counts = changes.reduce<Record<string, number>>((m, c) => ((m[c.kind] = (m[c.kind] ?? 0) + 1), m), {});
        unreadable = new Set(failures.map((f) => f.relPath));
        out = reconciled;
      }
      const go = await applyGoInventory(out, { root: checkout.path, excluded, ...(goSourceOf(this.deps.manifestSources) ? { goSource: goSourceOf(this.deps.manifestSources)! } : {}) });
      out = go.sbom;
      const gradle = await applyGradleResolution(out, { root: checkout.path, excluded, ...(this.deps.gradleResolver ? { resolver: this.deps.gradleResolver } : {}) });
      out = gradle.sbom;
      const mavenResolver = this.deps.mavenResolver ?? (isMavenResolverPort(this.deps.gradleResolver) ? this.deps.gradleResolver : undefined);
      const maven = await applyMavenResolution(out, { root: checkout.path, excluded, ...(mavenResolver ? { resolver: mavenResolver } : {}) });
      out = maven.sbom;
      out = (await applySbtResolution(out, { root: checkout.path, excluded, ...(this.deps.sbtResolver ? { resolver: this.deps.sbtResolver } : {}) })).sbom;
      out = (await applyClojureResolution(out, { root: checkout.path, excluded, ...(this.deps.clojureResolver ? { resolver: this.deps.clojureResolver } : {}) })).sbom;
      let vendoredCount = 0;
      if (this.deps.vendored !== false && opts?.vendored !== false) {
        const vendored = await (this.deps.vendored ?? new FsVendoredLibrarySource({ runner: this.deps.runner, logger: log }))
          .scan({ root: checkout.path, tenantId: ctx.tenantId, targetId: target.id, excluded });
        vendoredCount = vendored.assets.length;
        out = mergeVendoredIntoSbom(out, vendored);
        // Code no package manager declares, identified by fingerprints / binary metadata / build scripts (opt-in).
        const codeScan = this.deps.codeScan ?? DEFAULT_CODE_SCAN_SETTINGS;
        if (codeScan.enabled && opts?.codeScan !== false) {
          const code = await scanCodeWithoutManifests({
            root: checkout.path, runner: this.deps.runner, tenantId: ctx.tenantId, targetId: target.id, excluded, settings: codeScan, logger: log,
            index: await (this.deps.fingerprintIndex ?? bundledFingerprintIndex()).load(), headerLibraries: vendored.libraries,
            externalPins: vendored.externalPins ?? [], ...(this.deps.workDir ? { workDir: this.deps.workDir } : {}), ...(this.deps.http ? { http: this.deps.http } : {}),
          });
          out = { ...out, coverageGaps: dropResolvedPinGaps(out.coverageGaps ?? [], code.resolvedPins) };
          out = mergeIdentifiedIntoSbom(out, code.components, code.coverageGaps);
        }
      }
      // Close the most common census gaps (measured on the golden corpus): workflows, base images, vendored JS.
      const readers = this.deps.gapReaders ?? {};
      let actionRefs = 0;
      let imageRefs: string[] = [];
      let vendoredJs = 0;
      if (readers.actions !== false) {
        const a = await applyActionsInventory(out, { root: checkout.path, excluded });
        out = a.sbom;
        actionRefs = a.discovery.references.length;
      }
      if (readers.images !== false) {
        const i = applyImageInventory(out, { root: checkout.path, excluded });
        out = i.sbom;
        imageRefs = imageTargetsOf(i.discovery);
      }
      if (readers.vendoredJs !== false) {
        const j = await applyVendoredJavaScript(out, { root: checkout.path, excluded });
        out = j.sbom;
        vendoredJs = j.result.libraries.length;
      }
      // Assets added after reconcile (Go, Gradle, Maven) follow the same dev-tree rule (testdata/, fixtures/, ...).
      out = applyDevTreeScope(out);
      // Declaration lines of direct dependencies and the chains that bring transitive ones in.
      let where = { lines: 0, chains: 0, declared: 0 };
      if (this.deps.manifestSources?.length) {
        const w = await applyWhereToFix(out, {
          root: checkout.path, sources: this.deps.manifestSources,
          onError: (rel, e) => log.warn('where-to-fix skipped a file', { manifest: rel, error: e instanceof Error ? e.name : 'unknown' }),
        });
        out = w.sbom;
        where = { lines: w.lines, chains: w.chains, declared: w.declared };
      }
      // Every manifest no component came from is a named gap (sbt, deps.edn, cabal, renv, Podfile.lock, ...).
      // sbt and Clojure builds always come back as packages or as their own precise gap: never a census line too.
      const jvmHandled = [...(await findSbtBuilds(checkout.path, excluded)).flatMap((b) => b.files), ...(await findClojureProjects(checkout.path, excluded))];
      // A manifest covered by an editable / local-path install is not a gap; say why in the log (not in the SBOM,
      // so the dependency fingerprint and golden snapshots do not change).
      // sbt / Clojure files come back as packages or as their own gap line (which names the build, not the file).
      const censusCovered = new Map<string, string>(jvmHandled.map((p) => [p, 'sbt or Clojure build']));
      const census = await manifestCensus(out, {
        root: checkout.path, excluded, alreadyReported: new Set([...unreadable, ...jvmHandled]),
        onCovered: (c) => {
          censusCovered.set(c.relPath, c.coveredBy.join(', '));
          log.info('census_covered', { target_id: target.id, rule: c.rule, path: c.relPath, covered_by: c.coveredBy });
        },
      });
      out = withGaps(out, censusGaps(census));
      // The fixture files left out are one coverage note (typed 'not-inventoried' with the real count).
      out = withFixtureSkipGap(out, fixturesSkipped);
      // No silent misses. A dependency file no reader read or named becomes a named gap; the warning means a reader bug.
      const silent = silentSkips(out, await listDependencyFiles(checkout.path, excluded), { covered: censusCovered });
      if (silent.length) {
        log.warn('silent_skip', { target_id: target.id, files: silent.length });
        out = withGaps(out, silentSkipGaps(silent).map((g) => g.detail));
      }
      // WP-70 B5: every text gap also exists typed (Sbom.gaps), so the worker and dashboard count what the CLI shows.
      out = withTypedGaps(out);
      // Every gap carries "How to close it" (TODO(contracts): CoverageGap.fix).
      if (this.deps.gapFixes && out.gaps?.length) out = { ...out, gaps: withGapFixes(out.gaps, { imageRefs }) };
      // How much each gap may hide (TODO(contracts): CoverageGap.estimate).
      if (out.gaps?.length) out = { ...out, gaps: withGapEstimates(out.gaps, this.deps.dependencyCounts ? { dependencyCounts: this.deps.dependencyCounts } : {}) };
      log.info('sbom generated', {
        sbom_id: out.id, components: out.components.length, reconciled: counts, gradle_resolved: gradle.added, maven_resolved: maven.added, vendored: vendoredCount,
        go_vendor_dropped: go.vendorDropped, unread_manifests: census.length, manifest_parse_failures: unreadable.size, coverage_gaps: out.coverageGaps?.length ?? 0,
        action_refs: actionRefs, image_refs: imageRefs.length, vendored_js: vendoredJs, declaration_lines: where.lines, dependency_chains: where.chains, declared_in: where.declared,
        fixture_files_skipped: fixturesSkipped,
      });
      progress?.({ phase: 'inventoried', packages: out.components.length, ...skippedNote });
      return out;
    }
  }
}

/**
 * Classifies a coverage-gap line produced by the inventory (resolvers, readers, census) into a typed CoverageGap.
 * Wording-based; unknown lines become 'not-inventoried' with the line as detail, so nothing is dropped.
 */
export function classifyGapLine(line: string): CoverageGap {
  // "<path>: ..." or "<Tool> <path>: ..." (Maven / Gradle / sbt / Clojure resolver lines).
  const path = /^(?:[A-Z][A-Za-z]* )?([^\s:]+\.[A-Za-z0-9]+): /.exec(line)?.[1];
  const count = Number(/\((\d+) (?:entries|entry)/.exec(line)?.[1] ?? /^(?:[^:]*: )?(\d+) /.exec(line)?.[1] ?? 1) || 1;
  const kind: CoverageGap['kind'] =
    /resolution failed|could not be read|failed resolving|cannot be resolved|could not resolve|BOM .* has no resolvable/i.test(line) ? 'resolution-failed'
      : /could not be (?:read|parsed)|cannot parse|parse error/i.test(line) ? 'parse-error'
        : /not pinned|no exact version|unresolvable version|no version|cannot be resolved without restore/i.test(line) ? 'unresolved-version'
          : /not inventoried|is off|not read|were not inventoried|no lockfile/i.test(line) ? 'unread-manifest'
            : 'not-inventoried';
  return { kind, ...(path ? { path } : {}), count, detail: line };
}

/** Adds a typed gap for every coverageGaps line that has none yet (same detail text). Deterministic. */
export function withTypedGaps(sbom: Sbom): Sbom {
  const have = new Set((sbom.gaps ?? []).map((g) => g.detail));
  const extra = (sbom.coverageGaps ?? []).filter((l) => !have.has(l)).map(classifyGapLine);
  if (!extra.length) return sbom;
  return { ...sbom, gaps: [...(sbom.gaps ?? []), ...extra].sort((a, b) => (a.detail < b.detail ? -1 : a.detail > b.detail ? 1 : 0)) };
}

/** `skipped` of a dependency-file checkout (GitHubAppClient / LocalCheckoutGitHubClient add it to the contract shape). */
function skippedOf(co: object): { path: string; reason: string }[] {
  const s = (co as { skipped?: unknown }).skipped;
  return Array.isArray(s) ? s.filter((x): x is { path: string; reason: string } => typeof x?.path === 'string' && typeof x?.reason === 'string') : [];
}

/** Adds coverage gaps (deduplicated, sorted). */
export function withGaps(sbom: Sbom, gaps: readonly string[]): Sbom {
  if (!gaps.length) return sbom;
  return { ...sbom, coverageGaps: [...new Set([...(sbom.coverageGaps ?? []), ...gaps])].sort() };
}

/** Assets whose manifest lives in a dev-only tree (DEV_TREE_DIRS: tools/, test/, docs/, testdata/, fixtures/) get scope development. */
export function applyDevTreeScope(sbom: Sbom): Sbom {
  if (!sbom.components.some((a) => a.location.scope !== 'development' && isDevTreePath(a.location.manifestPath))) return sbom;
  return {
    ...sbom,
    components: sbom.components.map((a) => (a.location.scope !== 'development' && isDevTreePath(a.location.manifestPath) ? { ...a, location: { ...a.location, scope: 'development' as const } } : a)),
  };
}

// ---------------------------------------------------------------- Go
const goSourceOf = (sources: readonly ManifestSource[] | undefined) => sources?.find((s) => s.ecosystem === 'go');

const exists = async (p: string) => stat(p).then(() => true, () => false);

/**
 * Go inventory rules that reconcile (exact versions only) cannot express, applied after it:
 *   - a Go module's vendor/ tree is the SAME build list as its go.mod, never a second inventory: Go assets attributed to
 *     <dir>/vendor/modules.txt move to <dir>/go.mod (deduplicated), and every other manifest under <dir>/vendor/ (upstream
 *     docs/lint tooling such as requirements.txt) is dropped (dogfood containerd);
 *   - declarations go.mod lists without an exact version are inventoried but never matched: local replaces and the zero
 *     pseudo-version as 'unresolved' (dogfood prometheus: 3 false positives), stdlib from a bare `go` directive as 'range'
 *     (a minimum, not the toolchain that builds it), with one coverage gap naming the affected go.mod files;
 *   - an exact asset left at a go.mod for such a declaration is removed (it would be matched).
 */
export async function applyGoInventory(
  sbom: Sbom,
  o: { root: string; goSource?: ManifestSource; excluded?: (rel: string) => boolean },
): Promise<{ sbom: Sbom; vendorDropped: number; gaps: string[] }> {
  // 1. vendor/ trees of Go modules.
  const goModDirs = new Map<string, boolean>();
  const isGoVendor = async (dir: string) => {
    let v = goModDirs.get(dir);
    if (v === undefined) { v = await exists(join(o.root, dir, 'go.mod')); goModDirs.set(dir, v); }
    return v;
  };
  let vendorDropped = 0;
  const kept: Asset[] = [];
  for (const a of sbom.components) {
    const mp = a.location.manifestPath;
    const m = mp ? /^(?:(.*)\/)?vendor\/(.+)$/.exec(mp) : null;
    if (!m || !(await isGoVendor(m[1] ?? ''))) { kept.push(a); continue; }
    if (a.ecosystem === 'go' && m[2] === 'modules.txt') {
      const manifestPath = m[1] ? `${m[1]}/go.mod` : 'go.mod';
      kept.push({ ...a, id: assetId(sbom.tenantId, sbom.targetId, manifestPath, (a.purl ?? a.cpe)!), location: { ...a.location, manifestPath } });
    } else {
      vendorDropped++;
    }
  }

  // 2. Non-exact go.mod declarations.
  const gaps: string[] = [];
  const rangeStdlib: string[] = [];
  let assets = kept;
  if (o.goSource) {
    const goSource = o.goSource;
    for (const { relPath } of await findManifests({ root: o.root, sources: [goSource], ...(o.excluded ? { excluded: o.excluded } : {}) })) {
      let decls;
      try { decls = goSource.parse(relPath, await readFile(join(o.root, relPath), 'utf8')); } catch { continue; }
      for (const d of decls) {
        if (d.resolved) continue;
        const range = d.constraint.startsWith('>=');
        const version = d.constraint.replace(/^>=\s*/, '');
        const purl = purlFor('go', d.name, version);
        if (!purl || !version) continue;
        if (range && d.name === 'stdlib') rangeStdlib.push(relPath);
        assets = assets.filter((a) => !(a.ecosystem === 'go' && a.location.manifestPath === relPath && a.name === d.name));
        assets.push({
          id: assetId(sbom.tenantId, sbom.targetId, relPath, purl), tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: 'go',
          name: d.name, version, versionStatus: range ? 'range' : 'unresolved',
          location: { targetId: sbom.targetId, manifestPath: relPath, direct: d.direct },
        });
      }
    }
  }
  if (rangeStdlib.length) {
    gaps.push(`Go stdlib: ${rangeStdlib.length} go.mod file(s) (${rangeStdlib.slice(0, 3).join(', ')}${rangeStdlib.length > 3 ? ', ...' : ''}) declare only a minimum Go version and no toolchain; the Go version that builds them is unknown, so stdlib advisories are not matched`);
  }
  const byId = new Map<string, Asset>();
  for (const a of assets) {
    const prev = byId.get(a.id);
    if (prev) prev.location = { ...prev.location, direct: prev.location.direct || a.location.direct };
    else byId.set(a.id, a);
  }
  const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  const components = [...byId.values()].sort((x, y) => cmp(x.purl ?? '', y.purl ?? '') || cmp(x.location.manifestPath ?? '', y.location.manifestPath ?? '') || cmp(x.id, y.id));
  const coverageGaps = [...new Set([...(sbom.coverageGaps ?? []), ...gaps])].sort();
  return { sbom: { ...sbom, components, ...(coverageGaps.length ? { coverageGaps } : {}) }, vendorDropped, gaps };
}

// ---------------------------------------------------------------- syft (OCI images)
export interface SyftOciSourceDeps {
  runner: CommandRunner;
  clock: Clock;
  bin?: string;
  timeoutMs?: number;
}

/** Image refs are passed as a single argv entry (no shell), but still reject anything that is not a plausible ref. */
const IMAGE_REF = /^[a-z0-9][a-z0-9._\-/:@]*$/i;

export function syftArgs(imageRef: string): string[] {
  // "registry:" pulls straight from the registry: no Docker daemon needed in the worker.
  return ['scan', `registry:${imageRef}`, '--output', 'cyclonedx-json@1.6', '--quiet'];
}

export class SyftOciSource implements InventorySource {
  readonly key = 'syft-oci' as const;
  constructor(private readonly deps: SyftOciSourceDeps) {}

  supports(target: Target): boolean {
    return target.kind === 'image';
  }

  async generateSbom(ctx: TenantContext, target: Target): Promise<Sbom> {
    if (!this.supports(target)) throw new Error(`syft-oci does not support target kind ${target.kind}`);
    if (!IMAGE_REF.test(target.ref) || target.ref.startsWith('-')) throw new SbomGenerationError('syft', 'invalid image reference');
    const log = ctx.logger.child({ target_id: target.id, source: this.key });
    const generatedAt = this.deps.clock.now().toISOString();
    const res = await this.deps.runner.run({
      bin: this.deps.bin ?? 'syft',
      args: syftArgs(target.ref),
      env: { SYFT_CHECK_FOR_APP_UPDATE: 'false' },
      timeoutMs: this.deps.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    });
    if (res.exitCode !== 0) {
      log.warn('syft exited non-zero', { exit_code: res.exitCode });
      throw new SbomGenerationError('syft', `exit code ${res.exitCode}`, res.exitCode);
    }
    const bom = parseCycloneDxJson(res.stdout);
    // syft reports the image's manifest digest as metadata.component.version.
    const digest = bom.metadata?.component?.version;
    const sbom = cycloneDxToSbom(bom, {
      tenantId: ctx.tenantId,
      targetId: target.id,
      generatedAt,
      generator: { name: 'syft', version: bomToolVersion(bom, 'syft') ?? SYFT_VERSION },
      sourceRevision: digest && /^sha256:[0-9a-f]{64}$/.test(digest) ? digest : target.ref,
    });
    log.info('sbom generated', { sbom_id: sbom.id, components: sbom.components.length });
    return sbom;
  }
}
