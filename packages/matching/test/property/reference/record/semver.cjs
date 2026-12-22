// SemVer 2.0.0 precedence reference: node-semver (strict parse, build metadata ignored by compare).
// Usage: SEMVER=/path/to/node_modules/semver node semver.cjs eco[,eco...] inputs... > ../semver.json
const fs = require('node:fs');
const semver = require(process.env.SEMVER || 'semver');
const [ecos, ...paths] = process.argv.slice(2);
const seen = new Set();
const vals = paths.flatMap((p) => fs.readFileSync(p, 'utf8').split('\n')).filter((l) => l && !l.startsWith('#') && !seen.has(l) && seen.add(l));
const ok = vals.filter((v) => semver.parse(v, { loose: false }) !== null);
const bad = vals.filter((v) => !ok.includes(v)).sort();
const sorted = ok.map((v, i) => [v, i]).sort((x, y) => semver.compare(x[0], y[0]) || x[1] - y[1]).map((x) => x[0]);
const order = [];
for (const v of sorted) {
  const last = order[order.length - 1];
  if (last && semver.compare(last[0], v) === 0) last.push(v); else order.push([v]);
}
const out = { ecosystems: ecos.split(','), reference: `node-semver ${require(`${process.env.SEMVER || 'semver'}/package.json`).version} (semver.compare)`, recordedWith: 'record/semver.cjs', order, rejected: bad.sort() };
process.stdout.write(JSON.stringify(out, null, 1) + '\n');
