/**
 * Records ground-truth.json for one golden image case. Run by hand, after build.mts, with the tools' JSON:
 *
 *   grype registry:<ref> --platform linux/amd64 -o json --file grype.json            (grype 0.122.1)
 *   osv-scanner scan image --archive --all-vulns --format json --output-file osv.json <image.tar>   (osv-scanner 2.7.1)
 *   cd apps/cli && npx tsx test/golden-images/record-ground-truth.mts <name> grype.json osv.json
 *
 * Keeps only the comparable keys (ground-truth.ts), never the tools' raw output.
 */
import { readFile, readdir, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { grypeKeys, osvScannerKeys, type GroundTruth } from './ground-truth.js';

const [name, grypePath, osvPath, osvData = 'osv.dev'] = process.argv.slice(2);
if (!name || !grypePath || !osvPath) throw new Error('usage: record-ground-truth.mts <name> <grype.json> <osv-scanner.json>');
const caseDir = join(new URL('./', import.meta.url).pathname, name);
const image = (await readFile(join(caseDir, 'IMAGE'), 'utf8')).trim().split(/\s+/)[0]!;
const grype = JSON.parse(await readFile(grypePath, 'utf8'));
const osv = JSON.parse(await readFile(osvPath, 'utf8'));
// Multi-CVE errata kept under their own id by the advisory plane: their upstream CVEs, from the case's own OSV subset.
const recordCves: Record<string, string[]> = {};
for (const z of existsSync(join(caseDir, 'osv')) ? (await readdir(join(caseDir, 'osv'))).sort() : []) {
  const zip = join(caseDir, 'osv', z);
  for (const f of execFileSync('unzip', ['-Z1', zip], { encoding: 'utf8', maxBuffer: 1 << 28 }).split('\n').filter((x) => x.endsWith('.json'))) {
    const rec = JSON.parse(execFileSync('unzip', ['-p', zip, f], { encoding: 'utf8', maxBuffer: 1 << 28 })) as { id: string; aliases?: string[]; upstream?: string[] };
    const cves = [...new Set((rec.upstream ?? []).filter((u) => /^CVE-\d{4}-\d+$/.test(u)))].sort();
    if (cves.length > 1 && !(rec.aliases ?? []).some((a) => a.startsWith('CVE-'))) recordCves[rec.id] = cves;
  }
}
const gt: GroundTruth = {
  image,
  recordCves: Object.fromEntries(Object.entries(recordCves).sort(([a], [b]) => (a < b ? -1 : 1))),
  recordedAt: new Date().toISOString().slice(0, 10),
  grype: { tool: 'grype', version: grype.descriptor.version, data: `grype db built ${grype.descriptor.db?.status?.built ?? grype.descriptor.db?.built ?? 'unknown'}`, keys: grypeKeys(grype) },
  osvScanner: { tool: 'osv-scanner (image mode, --all-vulns)', version: '2.7.1', data: osvData, keys: osvScannerKeys(osv) },
};
await writeFile(join(caseDir, 'ground-truth.json'), `${JSON.stringify(gt, null, 1)}\n`);
console.log(`${name}: grype ${gt.grype.keys.length} keys, osv-scanner ${gt.osvScanner.keys.length} keys`);
