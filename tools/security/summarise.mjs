#!/usr/bin/env node
// One-screen summary of a scan result.
// Usage: node tools/security/summarise.mjs semgrep <semgrep.json>
//        node tools/security/summarise.mjs audit <cvecatcher-report.json>
import { readFileSync } from 'node:fs';

const [kind, file] = process.argv.slice(2);
if (!kind || !file) {
  console.error('usage: summarise.mjs semgrep|audit <file.json>');
  process.exit(2);
}
const data = JSON.parse(readFileSync(file, 'utf8'));

if (kind === 'semgrep') {
  const results = data.results ?? [];
  const byRule = new Map();
  for (const r of results) {
    const k = `${r.extra?.severity ?? '?'} ${r.check_id}`;
    const e = byRule.get(k) ?? { n: 0, files: new Set() };
    e.n++;
    e.files.add(`${r.path}:${r.start?.line}`);
    byRule.set(k, e);
  }
  console.log(`semgrep: ${results.length} result(s), ${byRule.size} rule(s) fired, ${(data.errors ?? []).length} error(s), ${(data.paths?.scanned ?? []).length} file(s) scanned`);
  for (const [k, e] of [...byRule].sort((a, b) => b[1].n - a[1].n)) {
    console.log(`  ${String(e.n).padStart(3)}  ${k}`);
    for (const f of [...e.files].slice(0, 8)) console.log(`         ${f}`);
  }
} else if (kind === 'audit') {
  // The cvecatcher CLI JSON report. One line per (package@version, advisory), deduplicated across manifests.
  const findings = data.findings ?? [];
  const rows = new Map();
  for (const f of findings) {
    const key = `${f.asset?.purl}|${f.advisoryId}`;
    const r = rows.get(key) ?? {
      tier: f.priority?.tier ?? '?', score: f.priority?.score ?? 0, purl: f.asset?.purl ?? '?', id: [f.advisoryId, ...(f.aliases ?? [])].join('/'),
      cvss: f.cvss ?? '-', kev: f.kev, dev: f.priority?.factors?.devOnly ?? false, direct: false, fix: f.fix?.targetVersion ?? '-', summary: f.summary ?? '', manifests: 0,
    };
    r.manifests++;
    r.direct ||= Boolean(f.asset?.direct);
    rows.set(key, r);
  }
  const sorted = [...rows.values()].sort((a, b) => b.score - a.score);
  const tiers = {};
  for (const r of sorted) tiers[r.tier] = (tiers[r.tier] ?? 0) + 1;
  const prod = sorted.filter((r) => !r.dev);
  console.log(`dependency audit: ${findings.length} finding(s) across manifests, ${sorted.length} unique (package, advisory) ${JSON.stringify(tiers)}; runtime (not dev-only): ${prod.length}; components: ${typeof data.components === "number" ? data.components : (data.components ?? []).length}; coverage gaps: ${(data.gaps ?? data.coverageGaps ?? []).length}`);
  console.log('| tier | score | package | advisory | CVSS | KEV | dev-only | fix | manifests |');
  console.log('|---|---|---|---|---|---|---|---|---|');
  for (const r of sorted) console.log(`| ${r.tier} | ${r.score} | ${r.purl} | ${r.id} | ${r.cvss} | ${r.kev ? 'yes' : 'no'} | ${r.dev ? 'yes' : 'no'} | ${r.fix} | ${r.manifests} |`);
} else {
  console.error(`unknown kind ${kind}`);
  process.exit(2);
}
