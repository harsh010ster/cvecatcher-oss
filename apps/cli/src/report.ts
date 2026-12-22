/**
 * The Markdown report. Order: what was scanned and how much of it could be checked, the findings by priority and how
 * many have a fix; the changes that fix most, first; what was not checked, in plain words; then, folded, one row per
 * (advisory, package@version) with every manifest it appears in. The HTML report (report-html.ts) is easier to read. The JSON report (ScanResult) is the
 * machine-readable form and is not changed here: this is a pure view of it, deterministic for a given result.
 */
import { formatCoverage } from '@cvecatcher/matching';
import { planActions } from './actions.js';
import { groupFindings, type ReportRow } from './report-rows.js';
import type { ScanFinding, ScanResult } from './scan.js';

export { groupFindings, type ReportRow } from './report-rows.js';

const TIERS = ['critical', 'high', 'medium', 'low'] as const;
/** Manifests named in a row before the rest are counted ("and 18 more"). The JSON lists every one. */
const MAX_MANIFESTS = 6;
/** Changes listed under "What to do"; the HTML report lists all. */
const MAX_ACTIONS = 20;

const esc = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
/** A Markdown code span inside a table cell. */
const code = (s: string) => `\`${esc(s).replace(/`/g, "'")}\``;
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function fixText(f: ScanFinding): string {
  if (f.fix) {
    const notes = [f.fix.bump, ...(f.fix.withinConstraint ? [] : ['outside constraint']), ...(f.fix.remainingAdvisories.length ? ['still has advisories'] : [])];
    const parent = f.fix.parent ? ` via ${f.fix.parent.name} ${f.fix.parent.targetVersion}` : '';
    return `${f.fix.targetVersion}${parent} (${notes.join(', ')})`;
  }
  return f.fixStatus === 'not-released' ? 'no fix released yet' : '-';
}

/** The fix per manifest; one text when every manifest gets the same one. */
function rowFix(r: ReportRow): string {
  const byText = new Map<string, string[]>();
  for (const f of r.findings) {
    const t = fixText(f);
    const m = byText.get(t);
    const where = f.asset.manifestPath ?? '';
    if (m) { if (!m.includes(where)) m.push(where); } else byText.set(t, [where]);
  }
  if (byText.size === 1) return esc([...byText.keys()][0]!);
  return [...byText.entries()].sort(([a], [b]) => cmp(a, b)).map(([t, ms]) => `${esc(t)} in ${ms.sort(cmp).map((m) => esc(m || '?')).join(', ')}`).join('; ');
}

function manifestsText(r: ReportRow): string {
  const named = r.manifests.filter(Boolean);
  if (!named.length) return '-';
  const shown = named.slice(0, MAX_MANIFESTS).map(esc).join('<br>');
  return named.length > MAX_MANIFESTS ? `${shown}<br>and ${named.length - MAX_MANIFESTS} more (see the JSON report)` : shown;
}

function priorityText(r: ReportRow): string {
  const p = r.top.priority;
  return `${p.tier} (${p.score})${r.kev ? ' **KEV**' : ''}${r.malicious ? ' **MALICIOUS**' : ''}${r.devOnly ? ' dev-only' : ''}${r.uncertain ? ` **uncertain**: ${esc(r.uncertain)}` : ''}`;
}

function ownerText(r: ReportRow): string {
  const owners = [...new Set(r.findings.map((f) => `${f.owner.teamId} (${f.owner.resolvedBy})`))].sort(cmp);
  return owners.map(esc).join(', ');
}

function advisoryText(r: ReportRow): string {
  const cve = r.aliases.find((a) => a.startsWith('CVE-') && a !== r.advisoryId);
  return `${esc(r.advisoryId)}${cve ? ` (${esc(cve)})` : ''}`;
}

/** "Advisory data as of ...": the age of every advisory source behind this result. */
function advisoryDataLine(r: ScanResult): string | undefined {
  const parts = (r.advisoryData ?? []).map((d) => {
    const when = d.fetchedAt ? d.fetchedAt.slice(0, 16).replace('T', ' ') + ' UTC' : 'never loaded';
    const age = d.ageHours === null ? '' : `, ${d.ageHours < 48 ? `${Math.round(d.ageHours)} h` : `${Math.round(d.ageHours / 24)} days`} old`;
    return `${esc(d.source)} ${when}${age}${d.stale ? ' (**stale**: run with --refresh)' : ''}`;
  });
  return parts.length ? `**Advisory data as of**: ${parts.join('; ')}.` : undefined;
}

function ecosystemList(byEco: Record<string, number>): string {
  const entries = Object.entries(byEco).sort(([a, x], [b, y]) => y - x || cmp(a, b));
  return entries.length ? ` (${entries.map(([e, n]) => `${e} ${n}`).join(', ')})` : '';
}

export function renderMarkdown(r: ScanResult): string {
  const rows = groupFindings(r.findings);
  const tierCount = (t: string) => rows.filter((x) => x.top.priority.tier === t).length;
  const packages = new Set(rows.map((x) => `${x.ecosystem ?? ''}\0${x.name}\0${x.version}`)).size;
  const fixed = rows.filter((x) => x.fixed).length;
  const notReleased = rows.filter((x) => x.noFixReleased).length;
  const kev = rows.filter((x) => x.kev).length;
  const malicious = rows.filter((x) => x.malicious).length;
  const uncertain = rows.filter((x) => x.uncertain).length;
  const fixChecked = r.findings.some((f) => f.fix || f.fixStatus);
  const revision = r.sourceRevision ? ` at revision \`${r.sourceRevision.slice(0, 12)}\`` : '';
  const dataLine = advisoryDataLine(r);
  const totalSeconds = typeof r.timingsMs.total === 'number' ? ` in ${(r.timingsMs.total / 1000).toFixed(1)} s` : '';

  const lines: string[] = [
    `# cvecatcher report: ${esc(r.target)}`,
    '',
    '## Summary',
    '',
    `**Scanned**: ${esc(r.target)}${revision} on ${r.generatedAt.slice(0, 16).replace('T', ' ')} UTC${totalSeconds}: ${plural(r.components, 'component')} found${ecosystemList(r.componentsByEcosystem)}.`,
    '',
    `**Coverage**: ${formatCoverage(r.coverage)}. ` + r.coverage.byEcosystem.map((e) => `${e.key} ${e.checked}/${e.total}`).join(', ') + '.' +
      (r.coverageGaps.length ? ` ${plural(r.coverageGaps.length, 'part')} of the project could not be checked: see [What was not checked](#what-was-not-checked).` : ''),
    '',
    ...(dataLine ? [dataLine, ''] : []),
    rows.length
      ? `**Findings**: ${plural(rows.length, 'vulnerability', 'vulnerabilities')} in ${plural(packages, 'package version')}: ` +
        `${TIERS.map((t) => `${tierCount(t)} ${t}`).join(', ')}.` +
        (r.findings.length !== rows.length ? ` (${r.findings.length} findings in the JSON report, which lists each manifest separately.)` : '')
      : '**Findings**: no known vulnerabilities in the components that were checked.',
    '',
  ];
  if (rows.length) {
    const facts = [
      fixChecked
        ? `${fixed} of ${rows.length} ${rows.length === 1 ? 'has' : 'have'} a fix available${notReleased ? `; ${notReleased} ${notReleased === 1 ? 'has' : 'have'} no fix released yet (affected, tracked, not actionable)` : ''}`
        : 'fixes were not looked up (--no-fixes)',
      ...(kev ? [`${kev} actively exploited (in CISA KEV)`] : []),
      ...(malicious ? [`${plural(malicious, 'malicious package')}`] : []),
      ...(uncertain ? [`${uncertain} uncertain (version not comparable exactly, see the Priority column)`] : []),
    ];
    lines.push(...facts.map((f) => `- ${f}`), '');
    const { actions } = planActions(r.findings);
    if (actions.length) {
      lines.push(
        '## What to do',
        '',
        `${plural(actions.length, 'change')} ${actions.length === 1 ? 'fixes' : 'fix'} ${fixed} of ${rows.length} problems. Most urgent first:`,
        '',
        '| Priority | Change | Fixes | Command |',
        '|---|---|---|---|',
        ...actions.slice(0, MAX_ACTIONS).map((x) =>
          `| ${x.rows[0]!.top.priority.tier} | ${esc(x.title)}${x.major ? ' (major version)' : ''} | ${x.rows.length} | ${x.kind === 'pin' ? 'see the HTML report' : x.commands.length ? x.commands.map((c) => code(c.command)).join('<br>') : '-'} |`),
        '',
        ...(actions.length > MAX_ACTIONS ? [`And ${actions.length - MAX_ACTIONS} more: see the HTML report.`, ''] : []),
      );
    }
  }
  lines.push('## What was not checked', '');
  if (r.coverageGaps.length) {
    lines.push(
      'No finding here does not mean safe: cvecatcher could not see or check the following, so they may contain vulnerabilities this report does not show.',
      '',
      '**Coverage gaps** (not seen, so not checked):',
      '',
      ...r.coverageGaps.map((g) => `- ${esc(g)}`),
      '',
    );
  } else {
    lines.push('Nothing was skipped: every component found was checked against the advisory data.', '');
  }
  if (rows.length) {
    lines.push(
      '## Findings',
      '',
      'One row per vulnerability and package version, highest priority first. "Found in" lists every manifest or lockfile that installs it.',
      '',
      `<details><summary>Show ${plural(rows.length, 'finding')}</summary>`,
      '',
      '| Priority | Advisory | Package | Found in | Fix | Owner | Summary |',
      '|---|---|---|---|---|---|---|',
      ...rows.map((x) =>
        `| ${priorityText(x)} | ${advisoryText(x)} | ${esc(x.name)}@${esc(x.version)}${x.direct ? '' : ' (transitive)'} | ${manifestsText(x)} | ${rowFix(x)} | ${ownerText(x)} | ${esc(x.summary).slice(0, 90)} |`),
      '',
      '</details>',
      '',
    );
  }
  lines.push(
    '## How to read this report',
    '',
    '- **Priority** combines severity (CVSS), active exploitation (CISA KEV), exploit likelihood (EPSS), whether the service is internet-facing and its environment. **dev-only**: only a development dependency installs it.',
    '- **Coverage** is the share of components vulnerabilities could be looked up for (known package type with an exact version). A **gap** is a part of the project that was not read or not checked.',
    '- **Fix** is the smallest upgrade that removes the vulnerability (`patch`/`minor`/`major`); "outside constraint" means the manifest\'s declared range must change too.',
    '',
  );
  return lines.join('\n');
}
