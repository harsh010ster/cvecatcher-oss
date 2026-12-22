#!/usr/bin/env node
// Sums vitest's per-package summary lines ("Test Files  3 passed (3)", "Tests  50 passed | 1 skipped (51)") from turbo logs.
//   node vitest-totals.mjs collect <job-name> <log>...   -> prints {job, packages, files, tests} JSON (one job's logs)
//   node vitest-totals.mjs sum <totals.json>...          -> markdown table of every job plus the grand total
// Used by CI: each test job writes its totals, the final verify job sums them, so the PR shows that the
// split layout ran exactly as many tests as the single job did. Cached turbo tasks replay their logs, so they count too.
import { readFileSync } from 'node:fs';

const ANSI = /\x1b\[[0-9;]*m/g;
const COUNT = /(\d+)\s+(passed|failed|skipped|todo)/g;

function counts(rest) {
  const c = { passed: 0, failed: 0, skipped: 0, todo: 0, total: 0 };
  for (const m of rest.matchAll(COUNT)) c[m[2]] += Number(m[1]);
  const t = /\((\d+)\)\s*$/.exec(rest);
  c.total = t ? Number(t[1]) : c.passed + c.failed + c.skipped + c.todo;
  return c;
}

function add(a, b) {
  const out = { ...a };
  for (const k of Object.keys(b)) out[k] = (out[k] ?? 0) + b[k];
  return out;
}

function collect(job, files) {
  const zero = { passed: 0, failed: 0, skipped: 0, todo: 0, total: 0 };
  let tests = { ...zero };
  let testFiles = { ...zero };
  const packages = {};
  for (const file of files) {
    let pkg = 'unknown';
    for (const raw of readFileSync(file, 'utf8').split('\n')) {
      const line = raw.replace(ANSI, '').replace(/^\d{4}-\d\d-\d\dT[\d:.]+Z /, ''); // GitHub's downloaded logs carry timestamps
      // turbo prefixes each line with "<package>:test: " (stream/prefix mode) or opens a "##[group]<package>:test" block.
      const p = /(@cvecatcher\/[\w.-]+):test/.exec(line);
      if (p) pkg = p[1];
      const body = line.replace(/^.*?:test:\s?/, '');
      let m;
      if ((m = /^\s*Test Files\s+(.*)$/.exec(body))) {
        const c = counts(m[1]);
        testFiles = add(testFiles, c);
        packages[pkg] = { ...(packages[pkg] ?? {}), files: add(packages[pkg]?.files ?? zero, c) };
      } else if ((m = /^\s*Tests\s+(.*\d.*)$/.exec(body))) {
        const c = counts(m[1]);
        tests = add(tests, c);
        packages[pkg] = { ...(packages[pkg] ?? {}), tests: add(packages[pkg]?.tests ?? zero, c) };
      }
    }
  }
  return { job, packages, files: testFiles, tests };
}

function fmt(c) {
  return `${c.total} (${c.passed} passed${c.skipped ? `, ${c.skipped} skipped` : ''}${c.todo ? `, ${c.todo} todo` : ''}${c.failed ? `, ${c.failed} FAILED` : ''})`;
}

const [cmd, ...args] = process.argv.slice(2);
if (cmd === 'collect') {
  const [job, ...files] = args;
  process.stdout.write(JSON.stringify(collect(job, files), null, 1) + '\n');
} else if (cmd === 'sum') {
  const jobs = args.map((f) => JSON.parse(readFileSync(f, 'utf8'))).sort((a, b) => a.job.localeCompare(b.job));
  const zero = { passed: 0, failed: 0, skipped: 0, todo: 0, total: 0 };
  let files = zero;
  let tests = zero;
  const lines = ['| job | packages | test files | tests |', '|---|---|---|---|'];
  for (const j of jobs) {
    files = add(files, j.files);
    tests = add(tests, j.tests);
    lines.push(`| ${j.job} | ${Object.keys(j.packages).map((p) => p.replace('@cvecatcher/', '')).sort().join(', ')} | ${fmt(j.files)} | ${fmt(j.tests)} |`);
  }
  lines.push(`| **total** | | **${fmt(files)}** | **${fmt(tests)}** |`);
  process.stdout.write(lines.join('\n') + '\n');
} else {
  console.error('usage: vitest-totals.mjs collect <job> <log>... | sum <totals.json>...');
  process.exit(2);
}
