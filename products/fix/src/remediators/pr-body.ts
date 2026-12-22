/**
 * renderPrBody: the markdown context cvecatcher puts into every remediation PR.
 * Pure and deterministic (references are deduplicated and sorted). Advisory text is untrusted public data,
 * so it is escaped for markdown tables and HTML.
 */
import type { Advisory, Finding, FixCandidate } from '@cvecatcher/contracts';

/** Escapes text so it cannot inject HTML/markdown structure (tables, links, comments). */
export function mdText(s: string): string {
  return s
    .replace(/\r?\n/g, ' ')
    .replace(/([\\`*_[\]|])/g, '\\$1')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .trim();
}

/** Inline code span that tolerates backticks in the value. */
export function mdCode(s: string): string {
  const clean = s.replace(/\r?\n/g, ' ').replace(/\|/g, '\\|');
  const fence = clean.includes('`') ? '``' : '`';
  return `${fence}${clean.includes('`') ? ` ${clean} ` : clean}${fence}`;
}

function safeUrl(u: string): string | null {
  try {
    const url = new URL(u);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    return url.toString().replace(/\(/g, '%28').replace(/\)/g, '%29').replace(/ /g, '%20');
  } catch {
    return null;
  }
}

/** Canonical advisory links derived from ids, plus the advisory's own references. Sorted, unique by URL. */
export function advisoryLinks(advisory: Advisory): { label: string; url: string }[] {
  const ids = [advisory.id, ...advisory.aliases];
  const links = new Map<string, string>();
  const put = (label: string, url: string) => {
    const u = safeUrl(url);
    if (u && !links.has(u)) links.set(u, label);
  };
  for (const id of [...new Set(ids)].sort()) {
    if (/^CVE-\d{4}-\d+$/.test(id)) put(`NVD ${id}`, `https://nvd.nist.gov/vuln/detail/${id}`);
    else if (/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/.test(id)) put(`GitHub ${id}`, `https://github.com/advisories/${id}`);
    if (/^[A-Za-z0-9.-]+-[A-Za-z0-9-]+$/.test(id)) put(`OSV ${id}`, `https://osv.dev/vulnerability/${id}`);
  }
  for (const r of advisory.references) put(r.type ? `${r.type.toLowerCase()}` : 'reference', r.url);
  return [...links.entries()]
    .map(([url, label]) => ({ label, url }))
    .sort((a, b) => (a.url < b.url ? -1 : a.url > b.url ? 1 : 0));
}

function pct(x: number): string {
  return `${(Math.round(x * 1000) / 10).toFixed(1)}%`;
}

const AI_LABEL = '🤖 AI-derived';

/** True if any part of the PR context was produced by an AI model (EU AI Act transparency). */
export function isAiDerived(finding: Finding, fix: FixCandidate): boolean {
  return finding.verdict?.source === 'ai' || fix.risk?.source === 'ai';
}

export function renderPrBody(finding: Finding, fix: FixCandidate, advisory: Advisory): string {
  const out: string[] = [];
  const a = finding.asset;
  const title = advisory.malicious ? 'Malicious package' : 'Security fix';
  out.push(`### ${title}: ${mdText(advisory.id)}`, '');
  if (advisory.summary) out.push(`**${mdText(advisory.summary)}**`, '');
  if (advisory.withdrawn) out.push(`> [!NOTE]`, `> This advisory was withdrawn on ${mdText(advisory.withdrawn)}.`, '');

  // ---- facts table
  const rows: [string, string][] = [];
  rows.push(['Package', `${mdCode(a.name)}${a.ecosystem ? ` (${a.ecosystem})` : ''}`]);
  const relocated = !!fix.parent && fix.fixedVersions.length === 0 && a.location.direct;
  if (relocated && fix.parent) {
    rows.push(['Replace with', `${mdCode(fix.parent.name)} ${mdCode(fix.parent.targetVersion)} (the old artifact has no fixed release)`]);
  } else {
    rows.push(['Upgrade', `${mdCode(fix.currentVersion)} → ${mdCode(fix.targetVersion)} (${fix.bump})`]);
    if (fix.parent) {
      rows.push(['Fixed by', `${mdCode(fix.parent.name)} ${mdCode(fix.parent.currentVersion)} → ${mdCode(fix.parent.targetVersion)} (${fix.parent.bump})`]);
    }
  }
  if (a.location.manifestPath) rows.push(['Manifest', mdCode(a.location.manifestPath)]);
  rows.push(['Dependency', a.location.direct ? 'direct' : 'transitive']);
  rows.push(['Within constraint', fix.withinConstraint ? 'yes' : 'no (manifest constraint is edited)']);
  rows.push(['Priority', `**${finding.priority.tier.toUpperCase()}** (${finding.priority.score}/100)`]);
  const cvss = [...advisory.cvss].sort((x, y) => (x.version < y.version ? 1 : x.version > y.version ? -1 : 0));
  for (const c of cvss) rows.push([`CVSS ${c.version}`, `${c.score !== undefined ? c.score.toFixed(1) : 'n/a'} ${mdCode(c.vector)}`]);
  if (advisory.epss) rows.push(['EPSS', `${pct(advisory.epss.score)} (percentile ${pct(advisory.epss.percentile)}, ${mdText(advisory.epss.date)})`]);
  if (advisory.kev) {
    const extra = [advisory.kev.dueDate ? `due ${mdText(advisory.kev.dueDate)}` : '', advisory.kev.knownRansomwareUse ? 'known ransomware use' : '']
      .filter(Boolean)
      .join(', ');
    rows.push(['CISA KEV', `**listed** since ${mdText(advisory.kev.dateAdded)}${extra ? ` (${extra})` : ''}`]);
  }
  const f = finding.priority.factors;
  const exposure = [f.internetFacing ? 'internet-facing' : 'internal', f.environment].join(', ');
  rows.push(['Exposure', exposure]);
  const aliases = [...new Set(advisory.aliases)].filter((x) => x !== advisory.id).sort();
  if (aliases.length) rows.push(['Aliases', aliases.map(mdText).join(', ')]);
  out.push('| | |', '|---|---|', ...rows.map(([k, v]) => `| ${k} | ${v} |`), '');

  // ---- links
  const links = advisoryLinks(advisory);
  if (links.length) {
    out.push('#### Advisory links', '');
    for (const l of links) out.push(`- [${mdText(l.label)}](${l.url})`);
    out.push('');
  }

  // ---- triage / VEX
  out.push('#### Triage (VEX)', '');
  const v = finding.verdict;
  if (!v) out.push('No triage verdict yet: treated as **affected**.');
  else {
    const label = v.source === 'ai' ? ` · ${AI_LABEL}${v.modelId ? ` (${mdCode(v.modelId)})` : ''}` : '';
    out.push(`- Verdict: **${v.verdict.replace(/_/g, ' ')}**${v.justification ? ` (${mdCode(v.justification)})` : ''}${label}`);
    out.push(`- Source: ${v.source} · analyzer ${mdCode(v.analyzer)} · confidence ${pct(v.confidence)}`);
    const ev = [...v.evidence]
      .map((e) => `${e.kind}${e.file ? ` ${mdCode(`${e.file}${e.line !== undefined ? `:${e.line}` : ''}`)}` : ''}: ${mdText(e.detail)}`)
      .sort()
      .slice(0, 5);
    for (const e of ev) out.push(`  - ${e}`);
  }
  out.push('');

  // ---- release risk
  out.push('#### Release risk', '');
  const r = fix.risk;
  if (!r || r.source === 'none') out.push('No release-risk assessment: **manual review required**.');
  else {
    const label = r.source === 'ai' ? ` · ${AI_LABEL}${r.modelId ? ` (${mdCode(r.modelId)})` : ''}` : '';
    out.push(`- Breaking change: **${r.breaking ? 'yes' : 'no'}** · confidence ${pct(r.confidence)}${label}`);
    const areas = [...new Set(r.areas)].sort();
    if (areas.length) out.push(`- Affected areas: ${areas.map(mdText).join(', ')}`);
  }
  out.push('');

  if (fix.remainingAdvisories.length) {
    out.push('> [!WARNING]', `> ${mdCode(fix.targetVersion)} is still affected by: ${[...fix.remainingAdvisories].sort().map(mdText).join(', ')}.`, '');
  }

  if (isAiDerived(finding, fix)) {
    out.push('> [!IMPORTANT]', `> ${AI_LABEL}: parts of this assessment were produced by an AI model. AI output never triggers auto-merge on its own; a human or a deterministic check decides.`, '');
  }

  out.push('<sub>Opened by cvecatcher Fix.</sub>');
  return out.join('\n');
}

/**
 * Body of a PR that fixes several findings with one change (findings sharing a parent). Sections are sorted by
 * finding id so every member's run renders the same text.
 */
export function renderGroupPrBody(
  change: { name: string; from: string; to: string; bump: string },
  members: { finding: Finding; fix: FixCandidate; advisory: Advisory | null }[],
): string {
  const sorted = [...members].sort((x, y) => (x.finding.id < y.finding.id ? -1 : x.finding.id > y.finding.id ? 1 : 0));
  const out = [
    `## Upgrade ${mdCode(change.name)} ${mdCode(change.from)} → ${mdCode(change.to)} (${change.bump})`,
    '',
    `This one change fixes ${sorted.length} finding${sorted.length === 1 ? '' : 's'}:`,
    '',
    ...sorted.map((m) => `- ${mdCode(m.finding.asset.name)} ${mdCode(m.finding.asset.version)}: ${mdText(m.advisory?.id ?? m.finding.advisoryId)}`),
    '',
  ];
  for (const m of sorted) {
    out.push('---', '');
    out.push(
      m.advisory
        ? renderPrBody(m.finding, m.fix, m.advisory).replace(/\n<sub>Opened by cvecatcher Fix\.<\/sub>$/, '')
        : `### Security fix: ${mdText(m.finding.advisoryId)}\n\nUpgrade ${mdCode(m.finding.asset.name)} ${mdCode(m.fix.currentVersion)} → ${mdCode(m.fix.targetVersion)} (${m.fix.bump}).\n`,
    );
    out.push('');
  }
  out.push('<sub>Opened by cvecatcher Fix.</sub>');
  return out.join('\n');
}
