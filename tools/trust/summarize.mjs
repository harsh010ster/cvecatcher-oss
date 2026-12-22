// Turns a cvecatcher CLI JSON result into the publishable open-vulnerability summary (no network, pure).
const TIERS = ['critical', 'high', 'medium', 'low'];

/** @param {any} result ScanResult from `cvecatcher scan --out` (<prefix>.json) */
export function summarize(result) {
  const byTier = Object.fromEntries(TIERS.map((t) => [t, 0]));
  const rows = new Map();
  for (const f of result.findings ?? []) {
    const tier = f.priority?.tier ?? 'low';
    const key = `${f.advisoryId}|${f.asset?.ecosystem ?? ''}|${f.asset?.name}|${f.asset?.version}`;
    if (rows.has(key)) continue;
    byTier[tier] = (byTier[tier] ?? 0) + 1;
    rows.set(key, {
      advisory: f.advisoryId,
      aliases: (f.aliases ?? []).slice(0, 5),
      ecosystem: f.asset?.ecosystem ?? null,
      package: f.asset?.name,
      version: f.asset?.version,
      direct: !!f.asset?.direct,
      tier,
      kev: !!f.kev,
      fixedIn: f.fix?.targetVersion ?? null,
      fixStatus: f.fixStatus ?? (f.fix ? 'available' : 'unknown'),
    });
  }
  const open = [...rows.values()].sort((a, b) => TIERS.indexOf(a.tier) - TIERS.indexOf(b.tier) || a.advisory.localeCompare(b.advisory) || String(a.package).localeCompare(String(b.package)));
  return {
    generatedAt: result.generatedAt,
    sourceRevision: result.sourceRevision,
    components: result.components,
    componentsByEcosystem: result.componentsByEcosystem ?? {},
    openVulnerabilities: open.length,
    byTier,
    withFix: open.filter((o) => o.fixedIn).length,
    coverageGaps: (result.gaps ?? []).length,
    advisoryData: (result.advisoryData ?? []).map((a) => ({ source: a.source, ageHours: a.ageHours, stale: a.stale })),
    open,
  };
}

export function summaryMarkdown(s) {
  const lines = [
    '# cvecatcher: our own open vulnerabilities',
    '',
    `Scanned revision \`${s.sourceRevision}\` on ${s.generatedAt}: ${s.components} components.`,
    '',
    `**${s.openVulnerabilities} open** (critical ${s.byTier.critical}, high ${s.byTier.high}, medium ${s.byTier.medium}, low ${s.byTier.low}); ${s.withFix} have a fix available. Coverage gaps: ${s.coverageGaps}.`,
    '',
  ];
  if (s.open.length) {
    lines.push('| Priority | Advisory | Package | Version | Direct | Fixed in |', '|---|---|---|---|---|---|');
    for (const o of s.open) lines.push(`| ${o.tier}${o.kev ? ' (KEV)' : ''} | ${o.advisory} | ${o.ecosystem ?? ''}/${o.package} | ${o.version} | ${o.direct ? 'yes' : 'no'} | ${o.fixedIn ?? 'no fix yet'} |`);
  }
  return `${lines.join('\n')}\n`;
}
