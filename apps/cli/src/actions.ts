/**
 * "What to do": the findings of a report grouped by the one change that fixes them. Hundreds of findings usually come
 * down to a few dozen upgrades. A pure view of a ScanResult, used by the HTML and the Markdown report.
 */
import type { Ecosystem, FixCandidate, FixRecipe } from '@cvecatcher/contracts';
import { createSchemeRegistry } from '@cvecatcher/matching';
import { groupFindings, type ReportRow } from './report-rows.js';
import type { ScanFinding } from './scan.js';

export interface FixAction {
  /** upgrade = change one package; pin = force versions of indirect packages; replace = a copied-in file. */
  kind: 'upgrade' | 'pin' | 'replace';
  title: string;
  /** Files to edit, "path" or "path:line", sorted. */
  files: string[];
  commands: { workingDir: string; command: string }[];
  /** Text to paste into `file` before running the commands. */
  snippet?: { file: string; text: string };
  /** pin only: packages left out of the snippet, because their installed versions need different pins. */
  notInSnippet: string[];
  /** The upgrade is a major version: the program's own code may need changes. */
  major: boolean;
  rows: ReportRow[];
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const uniq = (xs: string[]) => [...new Set(xs)].sort(cmp);
/** Copied-in browser files (jquery.min.js): no package manager installs them, so no install command applies. */
const COPIED_FILE = /\.(?:m?js|css)$/i;

/** The package version a person changes: the direct dependency that brings the package in, or the package itself. */
function upgradeOf(f: ScanFinding): { name: string; from: string; to: string; bump: FixCandidate['bump'] } {
  const fix = f.fix!;
  return fix.parent
    ? { name: fix.parent.name, from: fix.parent.currentVersion, to: fix.parent.targetVersion, bump: fix.parent.bump }
    : { name: f.asset.name, from: f.asset.version, to: fix.targetVersion, bump: fix.bump };
}

function keyOf(f: ScanFinding): string {
  const { asset: a, fix } = f;
  const r = fix!.recipe;
  const u = upgradeOf(f);
  const copied = COPIED_FILE.test(a.manifestPath ?? '');
  if (!copied && !fix!.parent && r?.kind === 'override') return ['pin', r.workingDir, r.snippet?.file ?? r.file, ...r.commands].join('\0');
  // One change per package: problems that need different versions are all fixed by the highest of them.
  return [copied ? 'replace' : 'upgrade', a.ecosystem ?? '', u.name, u.from].join('\0');
}

const schemes = createSchemeRegistry();
/** <0, 0, >0 by the ecosystem's own version order; versions it cannot order count as equal. */
function compareVersions(ecosystem: Ecosystem | undefined, a: string, b: string): number {
  try {
    return ecosystem && schemes.has(ecosystem) ? schemes.get(ecosystem).compare(a, b) : 0;
  } catch { return 0; }
}

type Json = { [k: string]: Json | string };
const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Adds `from` to `into`; returns false (and changes nothing) when a value would contradict one already there. */
function mergeJson(into: Json, from: Json): boolean {
  const conflicts = (a: Json, b: Json): boolean => Object.keys(b).some((k) => {
    if (!Object.hasOwn(a, k)) return false;
    const x = a[k]!; const y = b[k]!;
    return isObject(x) && isObject(y) ? conflicts(x, y) : x !== y;
  });
  if (conflicts(into, from)) return false;
  const add = (a: Json, b: Json): void => {
    for (const k of Object.keys(b)) {
      const x = Object.hasOwn(a, k) ? a[k]! : undefined; const y = b[k]!;
      if (isObject(x) && isObject(y)) add(x, y);
      else Object.defineProperty(a, k, { value: isObject(y) ? structuredClone(y) : y, enumerable: true, configurable: true, writable: true });
    }
  };
  add(into, from);
  return true;
}

function pinSnippet(findings: ScanFinding[]): Pick<FixAction, 'snippet' | 'notInSnippet'> {
  const byPackage = new Map<string, Map<string, { label: string; snippet: NonNullable<FixRecipe['snippet']> }>>();
  for (const f of findings) {
    const s = f.fix!.recipe!.snippet;
    if (!s) continue;
    const texts = byPackage.get(f.asset.name) ?? new Map();
    texts.set(s.text, { label: `${f.asset.name} ${f.asset.version} to ${f.fix!.targetVersion}`, snippet: s });
    byPackage.set(f.asset.name, texts);
  }
  const all = [...byPackage.entries()].sort(([a], [b]) => cmp(a, b));
  const file = all[0] && [...all[0][1].values()][0]!.snippet.file;
  if (!file) return { notInSnippet: [] };
  const merged: Json = {};
  const plain: string[] = [];
  const left: string[] = [];
  for (const [, texts] of all) {
    const list = [...texts.values()];
    let ok = list.length === 1;
    if (ok && list[0]!.snippet.language === 'json') {
      try {
        const v: unknown = JSON.parse(list[0]!.snippet.text);
        ok = isObject(v) && mergeJson(merged, v);
      } catch { ok = false; }
    } else if (ok) plain.push(list[0]!.snippet.text);
    if (!ok) left.push(...list.map((x) => x.label));
  }
  const text = [...(Object.keys(merged).length ? [JSON.stringify(merged, null, 2)] : []), ...plain].join('\n\n');
  return { ...(text ? { snippet: { file, text } } : {}), notInSnippet: left.sort(cmp) };
}

function actionOf(key: string, findings: ScanFinding[]): FixAction {
  const kind = key.startsWith('pin\0') ? 'pin' : key.startsWith('replace\0') ? 'replace' : 'upgrade';
  const first = findings[0]!;
  // Everything a person types comes from the findings that need the highest version.
  const top = findings.reduce((x, f) => (compareVersions(f.asset.ecosystem, upgradeOf(f).to, upgradeOf(x).to) > 0 ? f : x), first);
  const u = upgradeOf(top);
  const use = kind === 'pin' ? findings : findings.filter((f) => upgradeOf(f).to === u.to);
  const recipes = use.flatMap((f) => (f.fix!.recipe ? [f.fix!.recipe] : []));
  const files = kind === 'replace' || !recipes.length
    ? uniq(findings.map((f) => f.asset.manifestPath ?? '').filter(Boolean))
    : uniq(recipes.map((r) => (r.line ? `${r.file}:${r.line}` : r.file)));
  const commands = kind === 'replace' ? [] : [...new Map(recipes.flatMap((r) => r.commands.map((command) => [`${r.workingDir}\0${command}`, { workingDir: r.workingDir, command }] as const))).entries()]
    .sort(([a], [b]) => cmp(a, b)).map(([, c]) => c);
  const packages = uniq(findings.map((f) => f.asset.name)).length;
  const own = recipes.find((r) => r.snippet)?.snippet;
  const pin = kind === 'pin' ? pinSnippet(findings) : { ...(own && kind === 'upgrade' ? { snippet: { file: own.file, text: own.text } } : {}), notInSnippet: [] };
  const title = kind === 'pin'
    ? `Pin ${packages === 1 ? first.asset.name : `${packages} indirect packages`} in ${pin.snippet?.file ?? files[0] ?? 'the manifest'}`
    : kind === 'replace' ? `Replace the copied file of ${u.name} ${u.from} with ${u.to}` : `Upgrade ${u.name} ${u.from} to ${u.to}`;
  return {
    kind, title, files, commands, ...pin,
    major: findings.some((f) => upgradeOf(f).bump === 'major'),
    rows: groupFindings(findings),
  };
}

/** Every change that fixes something, most urgent first (then the one that fixes most), and the problems without a fix. */
export function planActions(findings: readonly ScanFinding[]): { actions: FixAction[]; withoutFix: ReportRow[] } {
  const groups = new Map<string, ScanFinding[]>();
  // Highest priority first, then by name and place: the plan does not depend on the order of the findings.
  const sorted = [...findings].sort((a, b) => b.priority.score - a.priority.score || cmp(a.asset.name, b.asset.name)
    || cmp(a.asset.version, b.asset.version) || cmp(a.advisoryId, b.advisoryId) || cmp(a.asset.manifestPath ?? '', b.asset.manifestPath ?? ''));
  for (const f of sorted) {
    if (!f.fix) continue;
    const k = keyOf(f);
    const g = groups.get(k);
    if (g) g.push(f); else groups.set(k, [f]);
  }
  const actions = [...groups.entries()].map(([k, g]) => actionOf(k, g)).sort((a, b) =>
    b.rows[0]!.top.priority.score - a.rows[0]!.top.priority.score || b.rows.length - a.rows.length || cmp(a.title, b.title));
  return { actions, withoutFix: groupFindings(sorted.filter((f) => !f.fix)) };
}
