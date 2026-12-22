/**
 * Weekly digest builder: a pure, deterministic function from findings + suppressions + released fixes (+ coverage
 * snapshots) to the digest model the weekly-digest template renders. Input order never changes the output.
 */
import type { Ecosystem, Finding, FindingState, FixRecipe, PriorityTier, Suppression } from '@cvecatcher/contracts';

export const DIGEST_MAX_ACTIONS = 10;
/** The weekly summary shows the top 3 action cards. */
export const DIGEST_MAX_CARDS = 3;

/** A fix that became available upstream (from Watch: a registry release that fixes an advisory). */
export interface ReleasedFix {
  advisoryId: string;
  ecosystem?: Ecosystem;
  packageName: string;
  fixedVersion: string;
  releasedAt: string;
  /** Open findings of the team this fix applies to. */
  findingIds?: readonly string[];
}

/** What the team's scans covered at one point in time. */
export interface CoverageSnapshot {
  /** Target refs scanned (repos, images, ...). */
  targets: readonly string[];
  /** Ecosystems seen across those targets. */
  ecosystems?: readonly string[];
}

export interface DigestInput {
  /** Half-open week [start, end), ISO timestamps. */
  period: { start: string; end: string };
  findings: readonly Finding[];
  /** Active suppressions by finding id (TriageStore.suppressions at period.end). */
  suppressions: ReadonlyMap<string, Suppression> | Readonly<Record<string, Suppression>>;
  fixes: readonly ReleasedFix[];
  coverage?: { before: CoverageSnapshot; after: CoverageSnapshot };
  /** Cap for topActions; default 10. */
  maxActions?: number;
}

export type DigestActionKind = 'upgrade' | 'review-pr' | 'triage' | 'mitigate';

export interface DigestAction {
  kind: DigestActionKind;
  targetRef: string;
  ecosystem?: Ecosystem;
  packageName: string;
  version: string;
  fixVersion?: string;
  /** Sorted, unique. */
  advisoryIds: string[];
  /** Sorted, unique. */
  findingIds: string[];
  /** Highest tier / score among the grouped findings. */
  tier: PriorityTier;
  score: number;
  /** Known exploited (KEV) or malicious package. */
  exploited: boolean;
}

export interface DigestFix {
  advisoryId: string;
  ecosystem?: Ecosystem;
  packageName: string;
  fixedVersion: string;
  releasedAt: string;
  findings: number;
}

export interface DigestModel {
  period: { start: string; end: string };
  counts: {
    /** Open and not suppressed. */
    open: number;
    /** Open findings created this week. */
    newThisWeek: number;
    /** Findings that reached FIXED this week. */
    fixedThisWeek: number;
    /** Open findings kept out of the list by a snooze / accepted risk / not-affected decision. */
    suppressed: number;
    /** Open, not suppressed, known exploited or malicious. */
    exploited: number;
    byTier: Record<PriorityTier, number>;
  };
  topActions: DigestAction[];
  /** Actions beyond the cap. */
  moreActions: number;
  /** The top 3 action cards (open, not suppressed), same order as the signed-in report. */
  cards: ActionCard[];
  /** Cards beyond the top 3. */
  moreCards: number;
  /** Nothing new this week ("quiet week, 0 new"). */
  quietWeek: boolean;
  fixesReleased: DigestFix[];
  coverage: {
    targetsNow: number;
    targetsAdded: string[];
    targetsRemoved: string[];
    ecosystemsAdded: string[];
    ecosystemsRemoved: string[];
  };
}

const OPEN_STATES: ReadonlySet<FindingState> = new Set(['NEW', 'AFFECTED', 'NEEDS_HUMAN', 'FIX_AVAILABLE', 'PR_OPEN', 'AWAITING_REVIEW']);
const TIER_RANK: Readonly<Record<PriorityTier, number>> = { low: 0, medium: 1, high: 2, critical: 3 };
const KIND_RANK: Readonly<Record<DigestActionKind, number>> = { upgrade: 0, 'review-pr': 1, triage: 2, mitigate: 3 };

export function isOpen(f: Finding): boolean {
  return OPEN_STATES.has(f.state);
}

export function isExploited(f: Finding): boolean {
  return f.priority.factors.kev || f.priority.factors.malicious;
}

function actionKind(f: Finding): DigestActionKind {
  switch (f.state) {
    case 'FIX_AVAILABLE':
      return 'upgrade';
    case 'PR_OPEN':
    case 'AWAITING_REVIEW':
      return 'review-pr';
    case 'NEEDS_HUMAN':
      return 'triage';
    default:
      return f.fix ? 'upgrade' : 'mitigate';
  }
}

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const inPeriod = (iso: string | undefined, p: DigestInput['period']): boolean => iso !== undefined && iso >= p.start && iso < p.end;
const uniqSorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort(cmp);

/** Action order: exploited first, then score, tier, and a stable tie-break on the identifying fields. */
export function compareActions(a: DigestAction, b: DigestAction): number {
  return (
    Number(b.exploited) - Number(a.exploited) ||
    b.score - a.score ||
    TIER_RANK[b.tier] - TIER_RANK[a.tier] ||
    cmp(a.targetRef, b.targetRef) ||
    cmp(a.packageName, b.packageName) ||
    cmp(a.version, b.version) ||
    KIND_RANK[a.kind] - KIND_RANK[b.kind] ||
    cmp(a.fixVersion ?? '', b.fixVersion ?? '') ||
    cmp(a.findingIds[0] ?? '', b.findingIds[0] ?? '')
  );
}

export function buildDigest(input: DigestInput): DigestModel {
  const { period } = input;
  const cap = Math.max(0, Math.floor(input.maxActions ?? DIGEST_MAX_ACTIONS));
  const suppressed = (id: string): boolean =>
    input.suppressions instanceof Map ? input.suppressions.has(id) : Object.prototype.hasOwnProperty.call(input.suppressions, id);

  // Same id twice (a caller paging with overlap): keep the most recently updated copy, deterministically.
  const byId = new Map<string, Finding>();
  for (const f of input.findings) {
    const prev = byId.get(f.id);
    if (!prev || f.updatedAt > prev.updatedAt || (f.updatedAt === prev.updatedAt && JSON.stringify(f) > JSON.stringify(prev))) byId.set(f.id, f);
  }
  const findings = [...byId.values()].sort((a, b) => cmp(a.id, b.id));

  const byTier: Record<PriorityTier, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  let open = 0, newThisWeek = 0, fixedThisWeek = 0, suppressedCount = 0, exploited = 0;
  const groups = new Map<string, DigestAction>();

  for (const f of findings) {
    if (f.state === 'FIXED' && inPeriod(f.fixedAt, period)) fixedThisWeek++;
    if (!isOpen(f)) continue;
    if (suppressed(f.id)) {
      suppressedCount++;
      continue;
    }
    open++;
    byTier[f.priority.tier]++;
    if (inPeriod(f.createdAt, period)) newThisWeek++;
    if (isExploited(f)) exploited++;

    const kind = actionKind(f);
    const fixVersion = kind === 'upgrade' || kind === 'review-pr' ? f.fix?.targetVersion : undefined;
    const key = JSON.stringify([kind, f.targetRef, f.asset.ecosystem ?? '', f.asset.name, f.asset.version, fixVersion ?? '']);
    const g = groups.get(key);
    if (!g) {
      groups.set(key, {
        kind, targetRef: f.targetRef, packageName: f.asset.name, version: f.asset.version,
        ...(f.asset.ecosystem ? { ecosystem: f.asset.ecosystem } : {}),
        ...(fixVersion ? { fixVersion } : {}),
        advisoryIds: [f.advisoryId], findingIds: [f.id], tier: f.priority.tier, score: f.priority.score, exploited: isExploited(f),
      });
    } else {
      g.advisoryIds = uniqSorted([...g.advisoryIds, f.advisoryId]);
      g.findingIds = uniqSorted([...g.findingIds, f.id]);
      if (TIER_RANK[f.priority.tier] > TIER_RANK[g.tier]) g.tier = f.priority.tier;
      g.score = Math.max(g.score, f.priority.score);
      g.exploited ||= isExploited(f);
    }
  }

  const actions = [...groups.values()].sort(compareActions);
  const cards = buildActionCards(findings.filter((f) => isOpen(f) && !suppressed(f.id)).map((f) => cardFindingOf(f)));

  const fixMap = new Map<string, DigestFix & { ids: Set<string> }>();
  for (const fx of input.fixes) {
    if (!inPeriod(fx.releasedAt, period)) continue;
    const key = JSON.stringify([fx.ecosystem ?? '', fx.packageName, fx.fixedVersion, fx.advisoryId]);
    const prev = fixMap.get(key);
    const ids = new Set([...(prev?.ids ?? []), ...(fx.findingIds ?? [])]);
    fixMap.set(key, {
      advisoryId: fx.advisoryId, packageName: fx.packageName, fixedVersion: fx.fixedVersion,
      ...(fx.ecosystem ? { ecosystem: fx.ecosystem } : {}),
      releasedAt: prev && prev.releasedAt < fx.releasedAt ? prev.releasedAt : fx.releasedAt,
      findings: ids.size, ids,
    });
  }
  const fixesReleased = [...fixMap.values()]
    .map(({ ids: _ids, ...rest }) => rest)
    .sort((a, b) => cmp(b.releasedAt, a.releasedAt) || cmp(a.packageName, b.packageName) || cmp(a.fixedVersion, b.fixedVersion) || cmp(a.advisoryId, b.advisoryId));

  const before = input.coverage?.before ?? input.coverage?.after ?? { targets: [] };
  const after = input.coverage?.after ?? { targets: [] };
  const diff = (a: readonly string[] = [], b: readonly string[] = []): string[] => uniqSorted(a.filter((x) => !b.includes(x)));

  return {
    period: { start: period.start, end: period.end },
    counts: { open, newThisWeek, fixedThisWeek, suppressed: suppressedCount, exploited, byTier },
    topActions: actions.slice(0, cap),
    moreActions: Math.max(0, actions.length - cap),
    cards: cards.slice(0, DIGEST_MAX_CARDS),
    moreCards: Math.max(0, cards.length - DIGEST_MAX_CARDS),
    quietWeek: newThisWeek === 0,
    fixesReleased,
    coverage: {
      targetsNow: new Set(after.targets).size,
      targetsAdded: diff(after.targets, before.targets),
      targetsRemoved: diff(before.targets, after.targets),
      ecosystemsAdded: diff(after.ecosystems, before.ecosystems),
      ecosystemsRemoved: diff(before.ecosystems, after.ecosystems),
    },
  };
}

// ---------------------------------------------------------------- WP-123 daily checks

/** What one daily check of a repository found, compared with the previous check. */
export interface CheckChanges {
  /** Findings first seen in this check. */
  newFindings: readonly Finding[];
  /** Findings that became exploited (KEV) since the previous check, new or not. */
  nowExploited: readonly Finding[];
  fixed: number;
}

export type CheckEmail =
  /** Nothing new: no report, no e-mail (the report shows "Checked today, nothing new"). */
  | { send: 'none' }
  /** Now exploited, or critical with a fix: the finding alert to the owning team within the hour, top card first. */
  | { send: 'alert'; findings: Finding[] }
  /** Everything else waits for the weekly summary. */
  | { send: 'digest' };

/**
 * Design section 2, "Daily checks": which e-mail a check causes. Pure; the caller (the daily-check workflow) sends the
 * existing finding alert for `alert` and nothing now for `digest` or `none`. A check that only fixed things sends
 * nothing (the weekly summary counts it).
 */
export function checkEmail(c: CheckChanges): CheckEmail {
  const urgent = new Map<string, Finding>();
  for (const f of c.nowExploited) urgent.set(f.id, f);
  for (const f of c.newFindings) if (isExploited(f) || (f.priority.tier === 'critical' && f.fix)) urgent.set(f.id, f);
  if (urgent.size) return { send: 'alert', findings: [...urgent.values()].sort((a, b) => Number(isExploited(b)) - Number(isExploited(a)) || b.priority.score - a.priority.score || cmp(a.id, b.id)) };
  return c.newFindings.length ? { send: 'digest' } : { send: 'none' };
}

/*
 * WP-123 action cards: the one model behind every rendering of a
 * card (signed-in report, free public report, audit text, alert e-mail, weekly summary). The block below is a verbatim
 * copy of apps/web/src/client/report/actions.ts (the browser bundle cannot import this package); apps/web
 * test/actionModelParity.test.ts fails when the two drift. TODO(contract-change): move it to a shared package.
 */
// ------------------------------------------------------------ BEGIN shared action-card model (keep in sync)

export type CardUrgency = 'fix-now' | 'this-week' | 'plan' | 'no-fix';
export type CardKind = 'direct' | 'parent' | 'override' | 'no-fix';
type CardBump = 'patch' | 'minor' | 'major';

export const CARD_URGENCIES: readonly CardUrgency[] = ['fix-now', 'this-week', 'plan', 'no-fix'];
export const CARD_URGENCY_LABEL: Readonly<Record<CardUrgency, string>> = { 'fix-now': 'Fix now', 'this-week': 'Fix this week', plan: 'Plan', 'no-fix': 'No fix yet' };

/** The fields of one finding a card needs. `cardFindingOf` builds it from a contracts Finding. */
export interface CardFinding {
  id: string;
  advisoryId: string;
  aliases: readonly string[];
  packageName: string;
  version: string;
  ecosystem?: string;
  targetRef: string;
  manifestPath?: string;
  line?: number;
  direct: boolean;
  introducedBy?: readonly (readonly string[])[];
  devOnly: boolean;
  tier: PriorityTier;
  score: number;
  /** On CISA KEV now (or a malicious package). */
  exploited: boolean;
  fix?: {
    targetVersion: string;
    bump: CardBump;
    withinConstraint: boolean;
    recipe?: FixRecipe;
    parent?: { name: string; currentVersion: string; targetVersion: string; bump: CardBump };
  };
  /** Advisory workaround text, when the advisory has one. */
  workaround?: string;
}

export interface CardWhy {
  findingId: string;
  advisoryId: string;
  exploited: boolean;
}

export interface ActionCard {
  /** Stable across checks while the change stays the same. */
  key: string;
  kind: CardKind;
  urgency: CardUrgency;
  /** "Fix now". */
  label: string;
  /** "fixes 3 vulnerabilities (1 exploited)". */
  headline: string;
  /** "Upgrade lodash 4.17.15 → 4.17.21". */
  title: string;
  /** "patch, within your version range" / "which brings body-parser 1.20.1" / ... */
  detail: string;
  targetRef: string;
  ecosystem: string;
  packageName: string;
  bump?: CardBump;
  /** true: only the lockfile changes. Absent for a card without a fix. */
  withinRange?: boolean;
  /** Where the person edits; null when the report does not know the file. */
  where: { file: string; line?: number; text: string; declaration?: string } | null;
  /** "Brought in by express 4.17.1 → body-parser 1.19.0" (indirect packages). */
  via?: string;
  commands: string[];
  /** Relative to the repository root; "" = root. */
  workingDir: string;
  /** "in services/payments" / "in the repository root". */
  runIn: string;
  snippet?: { file: string; language: string; text: string };
  /** "Then commit package.json and package-lock.json. We re-check on your next push." */
  then: string;
  why: CardWhy[];
  findingIds: string[];
  fixes: number;
  exploited: number;
  /** Every finding is only in build/test tools. */
  devOnly: boolean;
  /** Highest priority score of the grouped findings. */
  score: number;
  workaround?: string;
}

const TIER_ORDER: Readonly<Record<PriorityTier, number>> = { critical: 0, high: 1, medium: 2, low: 3 };
const BUMP_ORDER: Readonly<Record<CardBump, number>> = { patch: 0, minor: 1, major: 2 };
const URGENCY_ORDER: Readonly<Record<CardUrgency, number>> = { 'fix-now': 0, 'this-week': 1, plan: 2, 'no-fix': 3 };
const cmpStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
const dirOf = (p: string | undefined): string => (p && p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
const baseOf = (p: string | undefined): string => (p ? p.slice(p.lastIndexOf('/') + 1) : '');
const join = (dir: string, file: string): string => (dir ? `${dir}/${file}` : file);
const andList = (xs: readonly string[]): string => (xs.length <= 1 ? (xs[0] ?? '') : `${xs.slice(0, -1).join(', ')} and ${xs.at(-1)}`);

/** Urgency of one finding: exploited first, critical/high this week, the rest planned, no fix on its own. */
export function findingUrgency(f: Pick<CardFinding, 'exploited' | 'tier' | 'fix'>): CardUrgency {
  if (!f.fix) return 'no-fix';
  if (f.exploited) return 'fix-now';
  return f.tier === 'critical' || f.tier === 'high' ? 'this-week' : 'plan';
}

/** A contracts Finding as card input. `exploitedNow` overrides the stored KEV factor with today's data. */
export function cardFindingOf(f: Finding, exploitedNow?: boolean, workaround?: string): CardFinding {
  const loc = f.asset.location;
  return {
    id: f.id,
    advisoryId: f.advisoryId,
    aliases: f.aliases,
    packageName: f.asset.name,
    version: f.asset.version,
    ...(f.asset.ecosystem ? { ecosystem: f.asset.ecosystem } : {}),
    targetRef: f.targetRef,
    ...(loc.manifestPath ? { manifestPath: loc.manifestPath } : {}),
    ...(typeof loc.line === 'number' && loc.line > 0 ? { line: loc.line } : {}),
    direct: loc.direct,
    ...(loc.introducedBy && loc.introducedBy.length ? { introducedBy: loc.introducedBy } : {}),
    devOnly: f.priority.factors.devOnly === true || loc.scope === 'development' || loc.scope === 'build',
    tier: f.priority.tier,
    score: f.priority.score,
    exploited: (exploitedNow ?? f.priority.factors.kev === true) || f.priority.factors.malicious === true,
    ...(f.fix
      ? {
          fix: {
            targetVersion: f.fix.targetVersion,
            bump: f.fix.bump,
            withinConstraint: f.fix.withinConstraint,
            ...(f.fix.recipe ? { recipe: f.fix.recipe } : {}),
            ...(f.fix.parent ? { parent: f.fix.parent } : {}),
          },
        }
      : {}),
    ...(workaround ? { workaround } : {}),
  };
}

type Manager = 'npm' | 'pnpm' | 'yarn' | 'pip' | 'poetry' | 'uv' | 'pipenv' | 'maven' | 'gradle' | 'go' | 'cargo' | 'bundler' | 'composer' | 'nuget' | 'other';

/** The package manager, from the ecosystem and the manifest or lockfile name. */
export function managerOf(ecosystem: string | undefined, manifestPath: string | undefined): Manager {
  const b = baseOf(manifestPath).toLowerCase();
  switch (ecosystem) {
    case 'npm':
      return b === 'pnpm-lock.yaml' ? 'pnpm' : b === 'yarn.lock' ? 'yarn' : 'npm';
    case 'pypi':
      return b === 'poetry.lock' ? 'poetry' : b === 'uv.lock' ? 'uv' : b.startsWith('pipfile') ? 'pipenv' : b === 'pyproject.toml' ? 'poetry' : 'pip';
    case 'maven':
      return b.endsWith('.gradle') || b.endsWith('.gradle.kts') || b.endsWith('.lockfile') ? 'gradle' : 'maven';
    case 'go':
      return 'go';
    case 'cargo':
      return 'cargo';
    case 'rubygems':
      return 'bundler';
    case 'composer':
      return 'composer';
    case 'nuget':
      return 'nuget';
    default:
      return 'other';
  }
}

const MANIFEST: Partial<Record<Manager, { manifest: string; lock?: string }>> = {
  npm: { manifest: 'package.json', lock: 'package-lock.json' },
  pnpm: { manifest: 'package.json', lock: 'pnpm-lock.yaml' },
  yarn: { manifest: 'package.json', lock: 'yarn.lock' },
  pip: { manifest: 'requirements.txt' },
  poetry: { manifest: 'pyproject.toml', lock: 'poetry.lock' },
  uv: { manifest: 'pyproject.toml', lock: 'uv.lock' },
  pipenv: { manifest: 'Pipfile', lock: 'Pipfile.lock' },
  maven: { manifest: 'pom.xml' },
  gradle: { manifest: 'build.gradle' },
  go: { manifest: 'go.mod', lock: 'go.sum' },
  cargo: { manifest: 'Cargo.toml', lock: 'Cargo.lock' },
  bundler: { manifest: 'Gemfile', lock: 'Gemfile.lock' },
  composer: { manifest: 'composer.json', lock: 'composer.lock' },
  nuget: { manifest: '' },
};

const goV = (v: string): string => (v.startsWith('v') ? v : `v${v}`);
const mavenParts = (name: string): [string, string] => {
  const i = name.indexOf(':');
  return i > 0 ? [name.slice(0, i), name.slice(i + 1)] : [name, name];
};

/** The command that sets `name` to `version` for a direct dependency. */
function upgradeCommands(m: Manager, name: string, version: string, within: boolean): string[] {
  switch (m) {
    case 'npm':
      return [`npm install ${name}@${version}`];
    case 'pnpm':
      return [`pnpm add ${name}@${version}`];
    case 'yarn':
      return [`yarn add ${name}@${version}`];
    case 'pip':
      return [`pip install "${name}==${version}"`];
    case 'poetry':
      // The smallest upgrade that removes the vulnerability, never "the latest" (poetry update,
      // >= ranges, ^ ranges and composer update without --with resolve to the newest allowed version).
      return [`poetry add "${name}==${version}"`];
    case 'uv':
      return within ? [`uv lock --upgrade-package "${name}==${version}"`] : [`uv add "${name}==${version}"`];
    case 'pipenv':
      return [`pipenv install "${name}==${version}"`];
    case 'maven': {
      const [g, a] = mavenParts(name);
      return [`mvn versions:use-dep-version -Dincludes=${g}:${a} -DdepVersion=${version}`];
    }
    case 'gradle':
      return [];
    case 'go':
      return [`go get ${name}@${goV(version)}`, 'go mod tidy'];
    case 'cargo':
      return within ? [`cargo update -p ${name} --precise ${version}`] : [];
    case 'bundler':
      return within ? [`bundle update ${name} --conservative`] : [`bundle add ${name} --version "${version}"`];
    case 'composer':
      return within ? [`composer update ${name} --with ${name}:${version}`] : [`composer require "${name}:${version}"`];
    case 'nuget':
      return [`dotnet add package ${name} --version ${version}`];
    default:
      return [];
  }
}

/** The ecosystem's override mechanism for an indirect package (design section 3, option 2). */
function overrideOf(m: Manager, name: string, version: string, dir: string): Pick<FixRecipe, 'commands' | 'snippet' | 'changes'> {
  const at = (f: string) => join(dir, f);
  switch (m) {
    case 'npm':
      return { commands: ['npm install'], snippet: { file: at('package.json'), language: 'json', text: `"overrides": {\n  "${name}": "${version}"\n}` }, changes: [at('package.json'), at('package-lock.json')] };
    case 'pnpm':
      return { commands: ['pnpm install'], snippet: { file: at('package.json'), language: 'json', text: `"pnpm": {\n  "overrides": {\n    "${name}": "${version}"\n  }\n}` }, changes: [at('package.json'), at('pnpm-lock.yaml')] };
    case 'yarn':
      return { commands: ['yarn install'], snippet: { file: at('package.json'), language: 'json', text: `"resolutions": {\n  "${name}": "${version}"\n}` }, changes: [at('package.json'), at('yarn.lock')] };
    case 'maven': {
      const [g, a] = mavenParts(name);
      return {
        commands: [],
        snippet: { file: at('pom.xml'), language: 'xml', text: `<dependencyManagement>\n  <dependencies>\n    <dependency>\n      <groupId>${g}</groupId>\n      <artifactId>${a}</artifactId>\n      <version>${version}</version>\n    </dependency>\n  </dependencies>\n</dependencyManagement>` },
        changes: [at('pom.xml')],
      };
    }
    case 'gradle':
      return { commands: [], snippet: { file: at('build.gradle'), language: 'groovy', text: `dependencies {\n  constraints {\n    implementation("${name}:${version}")\n  }\n}` }, changes: [at('build.gradle')] };
    case 'pip':
    case 'pipenv':
    case 'poetry':
    case 'uv':
      return { commands: ['pip install -c constraints.txt -r requirements.txt'], snippet: { file: at('constraints.txt'), language: 'text', text: `${name}==${version}` }, changes: [at('constraints.txt')] };
    case 'go':
      return { commands: [`go get ${name}@${goV(version)}`, 'go mod tidy'], changes: [at('go.mod'), at('go.sum')] };
    case 'cargo':
      return { commands: [`cargo update -p ${name} --precise ${version}`], changes: [at('Cargo.lock')] };
    case 'bundler':
      return { commands: [`bundle update ${name} --conservative`], changes: [at('Gemfile.lock')] };
    case 'composer':
      return { commands: [`composer update ${name} --with ${name}:${version}`], changes: [at('composer.lock')] };
    case 'nuget':
      return { commands: [`dotnet add package ${name} --version ${version}`], changes: [] };
    default:
      return { commands: [], changes: [] };
  }
}

/** The recipe of one finding: its own (contracts v0.11, WP-122) or one derived here. Null without a fix. */
export function recipeOf(f: CardFinding, hint?: Manager): FixRecipe | null {
  if (!f.fix) return null;
  if (f.fix.recipe) return f.fix.recipe;
  const m = hint ?? managerOf(f.ecosystem, f.manifestPath);
  const dir = dirOf(f.manifestPath);
  const files = MANIFEST[m];
  const manifest = files?.manifest ? join(dir, files.manifest) : (f.manifestPath ?? '');
  const lock = files?.lock ? join(dir, files.lock) : undefined;
  const within = f.fix.withinConstraint;
  const changes = (onlyLock: boolean) => [...new Set([...(onlyLock && lock ? [] : manifest ? [manifest] : []), ...(lock ? [lock] : [])])];
  // Within the range, these managers' commands rewrite only the lockfile; npm, pnpm, yarn, pip, poetry and go also rewrite the manifest.
  const lockOnly = within && (m === 'uv' || m === 'cargo' || m === 'bundler' || m === 'composer');
  const p = f.fix.parent;
  if (!f.direct && p) {
    return { kind: 'parent', file: manifest || (f.manifestPath ?? ''), parent: { name: p.name, fromVersion: p.currentVersion, toVersion: p.targetVersion }, commands: upgradeCommands(m, p.name, p.targetVersion, false), workingDir: dir, changes: changes(false), withinRange: false };
  }
  if (!f.direct) {
    const o = overrideOf(m, f.packageName, f.fix.targetVersion, dir);
    return { kind: 'override', file: o.snippet?.file ?? (manifest || (f.manifestPath ?? '')), commands: o.commands, workingDir: dir, ...(o.snippet ? { snippet: o.snippet } : {}), changes: o.changes, withinRange: false };
  }
  return {
    kind: 'direct',
    file: f.manifestPath && f.line ? f.manifestPath : manifest || (f.manifestPath ?? ''),
    ...(f.line ? { line: f.line } : {}),
    commands: upgradeCommands(m, f.packageName, f.fix.targetVersion, within),
    workingDir: dir,
    changes: changes(lockOnly),
    withinRange: within,
  };
}

function viaOf(chains: readonly (readonly string[])[] | undefined): string | undefined {
  const c = chains?.[0];
  if (!c?.length) return undefined;
  const fmt = (x: string) => {
    const i = x.lastIndexOf('@');
    return i > 0 ? `${x.slice(0, i)} ${x.slice(i + 1)}` : x;
  };
  return `Brought in by ${c.map(fmt).join(' → ')}${chains!.length > 1 ? ` (and ${plural(chains!.length - 1, 'other path', 'other paths')})` : ''}`;
}

interface Group {
  key: string;
  kind: CardKind;
  recipe: FixRecipe | null;
  items: CardFinding[];
}

function groupKey(f: CardFinding, r: FixRecipe | null): { key: string; kind: CardKind } {
  if (!r || !f.fix) return { key: `${f.targetRef}|no-fix|${f.ecosystem ?? ''}|${f.packageName}@${f.version}|${f.manifestPath ?? ''}`, kind: 'no-fix' };
  if (r.kind === 'parent' && r.parent) return { key: `${f.targetRef}|parent|${r.file}|${r.parent.name}@${r.parent.toVersion}`, kind: 'parent' };
  return { key: `${f.targetRef}|${r.kind}|${r.file}|${f.ecosystem ?? ''}|${f.packageName}@${f.fix.targetVersion}`, kind: r.kind };
}

function cardOf(g: Group): ActionCard {
  const items = [...g.items].sort((a, b) => Number(b.exploited) - Number(a.exploited) || TIER_ORDER[a.tier] - TIER_ORDER[b.tier] || b.score - a.score || cmpStr(a.advisoryId, b.advisoryId) || cmpStr(a.id, b.id));
  const first = items[0]!;
  const r = g.recipe;
  const exploited = items.filter((f) => f.exploited).length;
  const urgency = items.map(findingUrgency).sort((a, b) => URGENCY_ORDER[a] - URGENCY_ORDER[b])[0]!;
  // The version the person edits: the declared one when a manifest names it, else every resolved version.
  const declared = items.filter((f) => f.manifestPath && !isLockfile(f.manifestPath));
  const versions = [...new Set((declared.length ? declared : items).map((f) => f.version))].sort();
  const why = items.map((f) => ({ findingId: f.id, advisoryId: f.advisoryId, exploited: f.exploited }));
  const fixes = items.length;
  const label = CARD_URGENCY_LABEL[urgency];
  const base = {
    key: g.key,
    kind: g.kind,
    urgency,
    label,
    targetRef: first.targetRef,
    ecosystem: first.ecosystem ?? '',
    packageName: first.packageName,
    why,
    findingIds: items.map((f) => f.id).sort(),
    fixes,
    exploited,
    devOnly: items.every((f) => f.devOnly),
    score: Math.max(...items.map((f) => f.score)),
    ...(first.workaround ? { workaround: first.workaround } : {}),
  };
  const via = first.direct ? undefined : viaOf(first.introducedBy);
  if (!r || g.kind === 'no-fix') {
    return {
      ...base,
      headline: `${plural(fixes, 'vulnerability', 'vulnerabilities')}${exploited ? ` (${exploited} exploited)` : ''}, no fix released yet`,
      title: `No fix released for ${first.packageName} ${versions.join(', ')}`,
      detail: first.workaround ? 'No fixed version is published yet; the advisory describes a workaround.' : 'No fixed version is published yet.',
      where: first.manifestPath ? { file: first.manifestPath, ...(first.direct && first.line ? { line: first.line } : {}), text: whereText(first.manifestPath, first.direct ? first.line : undefined) } : null,
      ...(via ? { via } : {}),
      commands: [],
      workingDir: dirOf(first.manifestPath),
      runIn: runInText(dirOf(first.manifestPath)),
      then: first.workaround ? 'Nothing to install yet: apply the workaround, or snooze it until a fix ships.' : 'Nothing to install yet. Snooze it or accept the risk until a fix ships.',
    };
  }
  const fixHeadline = `fixes ${plural(fixes, 'vulnerability', 'vulnerabilities')}${exploited ? ` (${exploited} exploited)` : ''}`;
  const to = first.fix!.targetVersion;
  const bump = items.map((f) => f.fix!.bump).sort((a, b) => BUMP_ORDER[b] - BUMP_ORDER[a])[0]!;
  const changesText = r.changes.length ? `Then commit ${andList(r.changes.map(baseOf))}.` : 'Then commit the change.';
  const common = {
    ...base,
    headline: fixHeadline,
    commands: [...r.commands],
    workingDir: r.workingDir,
    runIn: runInText(r.workingDir),
    ...(r.snippet ? { snippet: { ...r.snippet } } : {}),
    then: `${changesText} We re-check on your next push.`,
    ...(via ? { via } : {}),
  };
  if (g.kind === 'parent' && r.parent) {
    return {
      ...common,
      title: `Upgrade ${r.parent.name} ${r.parent.fromVersion} → ${r.parent.toVersion}`,
      detail: `which brings ${first.packageName} ${to}`,
      bump: first.fix!.parent?.bump ?? bump,
      withinRange: r.withinRange,
      where: r.file ? { file: r.file, ...(r.line ? { line: r.line } : {}), text: whereText(r.file, r.line), declaration: r.parent.name } : null,
    };
  }
  if (g.kind === 'override') {
    return {
      ...common,
      title: `Pin ${first.packageName} to ${to}`,
      detail: `${bump}, indirect: no upgrade of a direct dependency is known to fix ${versions.join(', ')}`,
      bump,
      withinRange: false,
      where: r.file ? { file: r.file, ...(r.line ? { line: r.line } : {}), text: whereText(r.file, r.line) } : null,
    };
  }
  return {
    ...common,
    title: `Upgrade ${first.packageName} ${versions.join(', ')} → ${to}`,
    detail: r.withinRange ? `${bump}, within your version range` : `${bump}, outside your version range: edit the manifest`,
    bump,
    withinRange: r.withinRange,
    where: r.file ? { file: r.file, ...(r.line ? { line: r.line } : {}), text: whereText(r.file, r.line), declaration: first.packageName } : null,
  };
}

const whereText = (file: string, line: number | undefined): string => (line ? `${file}, line ${line}` : file);
const runInText = (dir: string): string => (dir ? `in ${dir}` : 'in the repository root');

/** Card order: exploited first, then urgency, then effort (patch before minor before major, in range first), score. */
export function compareCards(a: ActionCard, b: ActionCard): number {
  const effort = (c: ActionCard) => (c.kind === 'no-fix' ? 9 : BUMP_ORDER[c.bump ?? 'major'] * 2 + (c.withinRange ? 0 : 1));
  return (
    Number(b.exploited > 0) - Number(a.exploited > 0) ||
    URGENCY_ORDER[a.urgency] - URGENCY_ORDER[b.urgency] ||
    effort(a) - effort(b) ||
    b.score - a.score ||
    b.fixes - a.fixes ||
    cmpStr(a.targetRef, b.targetRef) ||
    cmpStr(a.title, b.title) ||
    cmpStr(a.key, b.key)
  );
}

const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'poetry.lock', 'uv.lock', 'pipfile.lock', 'cargo.lock', 'gemfile.lock', 'composer.lock', 'go.sum', 'gradle.lockfile', 'packages.lock.json']);
const isLockfile = (p: string | undefined): boolean => LOCKFILES.has(baseOf(p).toLowerCase());

/**
 * The package manager per directory and ecosystem, from the lockfiles the findings came from: a package.json next to
 * a yarn.lock is upgraded with yarn, not npm.
 */
function managerHints(findings: readonly CardFinding[]): Map<string, Manager> {
  const out = new Map<string, Manager>();
  for (const f of findings) if (isLockfile(f.manifestPath)) out.set(`${f.targetRef}|${f.ecosystem ?? ''}|${dirOf(f.manifestPath)}`, managerOf(f.ecosystem, f.manifestPath));
  return out;
}

/** One card per change; input order never changes the output. */
export function buildActionCards(findings: readonly CardFinding[]): ActionCard[] {
  const groups = new Map<string, Group>();
  const hints = managerHints(findings);
  for (const f of [...findings].sort((a, b) => cmpStr(a.id, b.id))) {
    const recipe = recipeOf(f, hints.get(`${f.targetRef}|${f.ecosystem ?? ''}|${dirOf(f.manifestPath)}`));
    const { key, kind } = groupKey(f, recipe);
    const g = groups.get(key);
    if (g) {
      if (!g.items.some((x) => x.id === f.id)) g.items.push(f);
    } else groups.set(key, { key, kind, recipe, items: [f] });
  }
  return [...groups.values()].map(cardOf).sort(compareCards);
}

/** The card as plain text lines (audit document, text e-mail). Same wording and order as every other rendering. */
export function cardTextLines(c: ActionCard, withRepo = false): string[] {
  const out = [`${c.label} · ${c.headline}${withRepo ? ` · ${c.targetRef}` : ''}`, c.kind === 'no-fix' ? c.title : `${c.title} (${c.detail})`];
  if (c.kind === 'no-fix') out.push(`  ${c.detail}`);
  if (c.where) out.push(`  Where: ${c.where.text}${c.where.declaration ? ` (${c.where.declaration})` : ''}`);
  if (c.via) out.push(`  ${c.via}`);
  for (const cmd of c.commands) out.push(`  Run:   ${cmd}   (${c.runIn})`);
  if (c.snippet) out.push(`  Add to ${c.snippet.file}:`, ...c.snippet.text.split('\n').map((l) => `    ${l}`));
  if (c.workaround) out.push(`  Workaround: ${c.workaround}`);
  out.push(`  ${c.then}`);
  out.push(`  Why: ${c.why.map((w) => `${w.advisoryId}${w.exploited ? ' (exploited, KEV)' : ''}`).join(', ')}`);
  return out;
}

// ------------------------------------------------------------ END shared action-card model
