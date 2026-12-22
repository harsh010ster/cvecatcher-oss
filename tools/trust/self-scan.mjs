#!/usr/bin/env node
// WP-109 dogfooding as proof: runs the cvecatcher CLI on this repository and writes our own SBOM and open-vulnerability
// summary into docs/trust/self-scan/ for the Trust page. Needs network (advisory feeds, registries).
//
//   node tools/trust/self-scan.mjs [--out docs/trust/self-scan] [--db <advisory-db-dir>] [--dry-run]
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { summarize, summaryMarkdown } from './summarize.mjs';

const ROOT = resolve(fileURLToPath(new URL('../../', import.meta.url)));

function arg(name, dflt) {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
}

const outDir = resolve(ROOT, arg('--out', 'docs/trust/self-scan'));
const db = arg('--db', null);
const dry = process.argv.includes('--dry-run');
const prefix = join(outDir, 'report');
// Our product, not the test corpora: golden fixtures, recorded registries and test projects hold thousands of
// deliberately vulnerable manifests that we never ship.
export const EXCLUDES = ['**/test/**', '**/tests/**', '**/fixtures/**', '**/testdata/**', 'docs/**'];
const cmd = ['--filter', '@cvecatcher/cli', 'scan', ROOT, '--name', 'cvecatcher/cvecatcher', '--out', prefix, '--sbom-out', join(outDir, 'sbom.cdx.json'), ...EXCLUDES.flatMap((g) => ['--exclude', g]), ...(db ? ['--db', db] : [])];

if (dry) {
  console.log(`pnpm ${cmd.join(' ')}`);
  process.exit(0);
}
mkdirSync(outDir, { recursive: true });
const run = spawnSync('pnpm', cmd, { cwd: ROOT, stdio: 'inherit' });
// Exit code 1 = findings present (not an error); anything else is a failure.
if (run.status !== 0 && run.status !== 1) {
  console.error(`self-scan: the scan failed (exit ${run.status})`);
  process.exit(2);
}
const result = JSON.parse(readFileSync(`${prefix}.json`, 'utf8'));
// Repository-relative paths only: the absolute checkout path never gets published.
const summary = summarize({ ...result, target: 'cvecatcher' });
writeFileSync(join(outDir, 'summary.json'), `${JSON.stringify(summary, null, 2)}\n`);
writeFileSync(join(outDir, 'summary.md'), summaryMarkdown(summary));
console.log(`self-scan: ${summary.openVulnerabilities} open vulnerabilities, ${summary.components} components -> ${outDir}`);
