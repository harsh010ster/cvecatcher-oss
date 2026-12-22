/**
 * The HTML report: one file that opens in any browser, offline. What to do first, then a table of every problem to search
 * and filter, then what was not checked.
 *
 * Everything in it comes from the scanned repository and from public advisories, so none of it is trusted: every value goes
 * through `esc`, links are built from ids only, and the Content-Security-Policy allows this file's own script and nothing
 * else (no network, no other script). Without JavaScript the page still shows everything.
 */
import { createHash } from 'node:crypto';
import { planActions, type FixAction } from './actions.js';
import { groupFindings, type ReportRow } from './report-rows.js';
import type { ScanResult } from './scan.js';

const TIERS = ['critical', 'high', 'medium', 'low'] as const;
/** Files named in a table row before the rest are counted. The JSON lists every one. */
const MAX_FILES = 4;

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
const time = (iso: string) => `${iso.slice(0, 16).replace('T', ' ')} UTC`;

const CSS = `
:root{color-scheme:light dark;--bg:#f6f7f6;--card:#fff;--line:#dfe4e1;--text:#17211d;--muted:#59665f;--link:#0b5e46;--code:#eef1ef;--critical:#b3142b;--high:#a84300;--medium:#7a5a00;--low:#3f5b86}
@media(prefers-color-scheme:dark){:root{--bg:#0d1412;--card:#141e1a;--line:#2a3833;--text:#e8ece9;--muted:#a3afa9;--link:#e6c36a;--code:#1d2a25;--critical:#ff8a94;--high:#ffa565;--medium:#eec04d;--low:#a9c4f2}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:70rem;margin:0 auto;padding:2rem 1.25rem 4rem}
h1{font-size:1.7rem;line-height:1.25;margin:0;overflow-wrap:anywhere}
h2{font-size:1.25rem;margin:2.75rem 0 .35rem}
p{margin:.4rem 0}
a{color:var(--link)}
.muted{color:var(--muted)}
.lead{font-size:1.15rem;margin:1.1rem 0}
.note{border:1px solid var(--line);border-radius:8px;padding:.6rem .9rem;background:var(--card)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(8.5rem,1fr));gap:.6rem;margin:1rem 0 0;padding:0;list-style:none}
.tiles li{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:.7rem .9rem}
.tiles b{display:block;font-size:1.7rem;line-height:1.2}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
.tag{display:inline-block;justify-self:start;border:1px solid currentColor;border-radius:99px;padding:0 .55rem;font-size:.8rem;font-weight:600;white-space:nowrap}
.list{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-top:.8rem;overflow:hidden}
.list>details+details{border-top:1px solid var(--line)}
summary{cursor:pointer}
.list>details>summary{display:grid;grid-template-columns:5.4rem 1fr auto;gap:.8rem;align-items:center;padding:.7rem .95rem;list-style:none}
.list>details>summary::-webkit-details-marker{display:none}
.list>details>summary:hover{background:var(--code)}
.title{font-weight:600;overflow-wrap:anywhere}
.count{color:var(--muted);font-size:.92rem;white-space:nowrap}
.count::after{content:"+";display:inline-block;width:1rem;text-align:right}
details[open]>summary>.count::after{content:"\\2212"}
.body{padding:.2rem .95rem 1rem 7.15rem}
.body ul{margin:.3rem 0;padding-left:1.1rem}
.body li{margin:.2rem 0;overflow-wrap:anywhere}
pre{background:var(--code);border-radius:8px;padding:.6rem .8rem;overflow:auto;max-height:22rem;margin:.35rem 0;font-size:.88rem}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9em;overflow-wrap:anywhere}
.copy{position:relative}
button{font:inherit;font-size:.9rem;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:99px;padding:.25rem .8rem;cursor:pointer}
button[aria-pressed=true]{background:var(--text);color:var(--bg);border-color:var(--text)}
.copy button{position:absolute;top:.3rem;right:.3rem;border-radius:6px;font-size:.8rem;padding:.1rem .55rem}
:focus-visible{outline:2px solid var(--link);outline-offset:2px}
.tools{display:none;flex-wrap:wrap;gap:.45rem;align-items:center;margin:.8rem 0}
.js .tools{display:flex}
input{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:.35rem .7rem;flex:1 1 14rem;min-width:0}
.scroll{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:.93rem}
th{text-align:left;font-size:.85rem;color:var(--muted);font-weight:600}
th,td{padding:.55rem .8rem;vertical-align:top;border-bottom:1px solid var(--line)}
tr:last-child td{border-bottom:0}
td{overflow-wrap:anywhere;min-width:7rem}
td:nth-child(2){min-width:16rem}
.small{font-size:.87rem}
[hidden]{display:none!important}
@media(max-width:640px){.list>details>summary{grid-template-columns:1fr auto}.list>details>summary .title{grid-column:1/-1;grid-row:2}.body{padding-left:.95rem}}
@media print{.tools,.copy button{display:none!important}pre{max-height:none;white-space:pre-wrap}}
`;

const JS = `
(function(){
var d=document;d.documentElement.classList.add('js');
d.querySelectorAll('.copy').forEach(function(box){
  if(!navigator.clipboard)return;
  var b=d.createElement('button');b.type='button';b.textContent='Copy';
  b.addEventListener('click',function(){navigator.clipboard.writeText(box.querySelector('pre').textContent).then(function(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy'},1500)},function(){b.textContent='Select and copy'})});
  box.appendChild(b);
});
var q=d.getElementById('q');if(!q)return;
var rows=[].slice.call(d.querySelectorAll('#all tbody tr')),buttons=[].slice.call(d.querySelectorAll('[data-show]')),shown=d.getElementById('shown'),show='all';
var texts=rows.map(function(r){return r.textContent.toLowerCase()});
function apply(){
  var words=q.value.toLowerCase().split(/\\s+/).filter(Boolean),n=0;
  rows.forEach(function(r,i){
    var ok=(show==='all'||(' '+r.getAttribute('data-is')+' ').indexOf(' '+show+' ')>=0)&&words.every(function(w){return texts[i].indexOf(w)>=0});
    r.hidden=!ok;if(ok)n++;
  });
  shown.textContent=n+' of '+rows.length+' shown';
}
buttons.forEach(function(b){b.addEventListener('click',function(){
  show=b.getAttribute('data-show');buttons.forEach(function(x){x.setAttribute('aria-pressed',String(x===b))});apply();
})});
q.addEventListener('input',apply);apply();
})();
`;

const tag = (tier: string) => `<span class="tag ${esc(tier)}">${esc(tier)}</span>`;

/** Link to the public record of an advisory. The id is the only variable part. */
function advisory(r: ReportRow): string {
  const cve = r.aliases.find((a) => a.startsWith('CVE-') && a !== r.advisoryId);
  return `<a href="https://osv.dev/vulnerability/${encodeURIComponent(r.advisoryId)}" target="_blank" rel="noopener noreferrer">${esc(cve ?? r.advisoryId)}</a>`;
}

function flags(r: ReportRow): string {
  return [
    ...(r.kev ? ['<b class="critical">Used in real attacks</b>'] : []),
    ...(r.malicious ? ['<b class="critical">Malicious package</b>'] : []),
    ...(r.devOnly ? ['Development only'] : []),
    ...(r.uncertain ? [`Uncertain: ${esc(r.uncertain)}`] : []),
  ].join(' · ');
}

function copyBox(text: string): string {
  return `<div class="copy"><pre><code>${esc(text)}</code></pre></div>`;
}

function steps(a: FixAction): string {
  const out: string[] = [];
  const files = a.files.slice(0, 12).map((f) => `<code>${esc(f)}</code>`).join(', ') + (a.files.length > 12 ? ` and ${a.files.length - 12} more` : '');
  if (a.kind === 'replace') {
    out.push(`<p>This file was copied into the project, so no package manager updates it. Download the new version and replace ${files}.</p>`);
  } else if (a.kind === 'pin') {
    out.push('<p>Other packages bring these in, and no upgrade of those fixes them. Do the other changes first and scan again: this list usually gets shorter.</p>');
  } else if (files) out.push(`<p>Change ${files}.</p>`);
  if (a.snippet) out.push(`<p>Merge this into <code>${esc(a.snippet.file)}</code>:</p>`, copyBox(a.snippet.text));
  if (a.notInSnippet.length) {
    out.push(`<p>Not included above, because the project installs several versions that each need another fix:</p><ul>${a.notInSnippet.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`);
  }
  for (const dir of [...new Set(a.commands.map((c) => c.workingDir))]) {
    out.push(`<p>Run${dir ? ` in <code>${esc(dir)}</code>` : ' in the project folder'}:</p>`, copyBox(a.commands.filter((c) => c.workingDir === dir).map((c) => c.command).join('\n')));
  }
  if (a.major) out.push('<p class="muted">Includes a major version change. Read the release notes and run your tests.</p>');
  return out.join('');
}

function problemList(rows: ReportRow[], withPackage: boolean): string {
  return `<ul>${rows.map((r) => {
    const f = flags(r);
    return `<li>${advisory(r)} ${esc(r.summary)}${withPackage ? ` <span class="muted">(${esc(r.name)} ${esc(r.version)})</span>` : ''}${f ? ` · ${f}` : ''}</li>`;
  }).join('')}</ul>`;
}

function actionCard(a: FixAction): string {
  const n = plural(a.rows.length, 'problem');
  return `<details><summary>${tag(a.rows[0]!.top.priority.tier)}<span class="title">${esc(a.title)}</span><span class="count">fixes ${n}</span></summary>`
    + `<div class="body">${steps(a)}<details${a.rows.length <= 5 ? ' open' : ''}><summary>${n} this fixes</summary>${problemList(a.rows, true)}</details></div></details>`;
}

/** Problems without a fix, one card per package version. */
function openCards(rows: ReportRow[]): string {
  const groups = new Map<string, ReportRow[]>();
  for (const r of rows) {
    const k = `${r.ecosystem ?? ''}\0${r.name}\0${r.version}`;
    const g = groups.get(k);
    if (g) g.push(r); else groups.set(k, [r]);
  }
  return [...groups.values()].map((g) => {
    const files = [...new Set(g.flatMap((r) => r.manifests))].filter(Boolean);
    return `<details><summary>${tag(g[0]!.top.priority.tier)}<span class="title">${esc(g[0]!.name)} ${esc(g[0]!.version)}</span><span class="count">${plural(g.length, 'problem')}</span></summary>`
      + `<div class="body">${g.some((r) => r.malicious) ? '<p><b class="critical">This is reported as a malicious package. Check whether this exact version was installed, and remove it.</b></p>' : ''}`
      + `${files.length ? `<p>Found in ${files.slice(0, 12).map((f) => `<code>${esc(f)}</code>`).join(', ')}${files.length > 12 ? ` and ${files.length - 12} more` : ''}.</p>` : ''}${problemList(g, false)}</div></details>`;
  }).join('');
}

function fixCell(r: ReportRow): string {
  const texts = [...new Set(r.findings.map((f) => (f.fix
    ? f.fix.parent ? `${f.fix.targetVersion}, by upgrading ${f.fix.parent.name} to ${f.fix.parent.targetVersion}` : f.fix.targetVersion
    : f.fixStatus === 'not-released' ? 'No fix released yet' : 'Not known')))].sort();
  return texts.map(esc).join('<br>');
}

function tableRow(r: ReportRow): string {
  const tier = r.top.priority.tier;
  const files = r.manifests.filter(Boolean);
  const is = [tier, ...(r.kev ? ['exploited'] : []), ...(r.malicious ? ['malicious'] : []), ...(r.fixed ? ['fix'] : ['nofix'])].join(' ');
  const f = flags(r);
  return `<tr data-is="${esc(is)}"><td>${tag(tier)}</td><td>${esc(r.summary)}<br><span class="small">${advisory(r)}${f ? ` · ${f}` : ''}</span></td>`
    + `<td>${esc(r.name)} ${esc(r.version)}${r.direct ? '' : '<br><span class="small muted">indirect</span>'}</td>`
    + `<td class="small">${files.length ? files.slice(0, MAX_FILES).map(esc).join('<br>') + (files.length > MAX_FILES ? `<br>and ${files.length - MAX_FILES} more` : '') : '-'}</td><td>${fixCell(r)}</td></tr>`;
}

export function renderHtml(r: ScanResult, o: { note?: string } = {}): string {
  const rows = groupFindings(r.findings);
  const looked = r.findings.some((f) => f.fix || f.fixStatus);
  const { actions, withoutFix } = planActions(r.findings);
  const fixed = rows.filter((x) => x.fixed).length;
  const kev = rows.filter((x) => x.kev).length;
  const malicious = rows.filter((x) => x.malicious).length;
  const count = (t: string) => rows.filter((x) => x.top.priority.tier === t).length;
  const unchecked = r.coverage.total - r.coverage.checked;

  const lead = !rows.length
    ? 'No known problems in the packages that could be checked.'
    : actions.length
      ? `${plural(rows.length, 'known problem')}. ${plural(actions.length, 'change')} ${actions.length === 1 ? 'fixes' : 'fix'} ${fixed === rows.length ? 'all of them' : `${fixed.toLocaleString('en-US')} of them`}.`
      : `${plural(rows.length, 'known problem')}.${looked ? ' None has a fix yet.' : ' Fixes were not looked up in this scan.'}`;
  const stale = (r.advisoryData ?? []).filter((d) => d.stale).map((d) => d.source);
  const notes = [
    ...(o.note ? [o.note] : []),
    ...(stale.length ? [`The list of known problems is out of date for ${stale.join(', ')}. Scan again with --refresh.`] : []),
  ];
  const tile = (n: number, label: string, cls: string) => `<li><b class="${n ? cls : 'muted'}">${n.toLocaleString('en-US')}</b>${label}</li>`;
  const filter = (id: string, label: string, n: number) => (n ? `<button type="button" data-show="${id}" aria-pressed="${id === 'all'}">${label} ${n.toLocaleString('en-US')}</button>` : '');

  // Structured gaps carry a suggestion; lines without a structured twin are kept, so nothing is left out.
  const fixText = new Map((r.gaps ?? []).map((g) => [g.detail, (g as { fix?: { text?: string } }).fix?.text]));
  const gaps = [...new Set([...r.coverageGaps, ...fixText.keys()])];

  const hash = createHash('sha256').update(JS).digest('base64');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${hash}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${esc(r.target)}: security report</title>
<style>${CSS}</style>
</head>
<body>
<main>
<header>
<h1>Security report: ${esc(r.target)}</h1>
<p class="muted">Scanned ${esc(time(r.generatedAt))}${r.sourceRevision ? ` at <code>${esc(r.sourceRevision.slice(0, 12))}</code>` : ''} by cvecatcher</p>
</header>
<p class="lead">${esc(lead)}</p>
${notes.map((n) => `<p class="note">${esc(n)}</p>`).join('\n')}
<ul class="tiles">
${tile(kev, 'Used in real attacks', 'critical')}${malicious ? tile(malicious, malicious === 1 ? 'Malicious package' : 'Malicious packages', 'critical') : ''}
${TIERS.map((t) => tile(count(t), t[0]!.toUpperCase() + t.slice(1), t)).join('\n')}
</ul>
<p class="muted">Checked ${r.coverage.checked.toLocaleString('en-US')} of ${plural(r.coverage.total, 'package')}${gaps.length ? `. <a href="#not-checked">${unchecked ? 'See what was not checked' : 'See the notes on coverage'}</a>` : ''}.</p>
${actions.length ? `<section>
<h2>What to do</h2>
<p class="muted">Most urgent first. Open a line for the steps.</p>
<div class="list">${actions.map(actionCard).join('\n')}</div>
</section>` : ''}
${looked && withoutFix.length ? `<section>
<h2>No fix yet</h2>
<p class="muted">No upgrade fixes these today. See whether you need the package, or can avoid the affected part.</p>
<div class="list">${openCards(withoutFix)}</div>
</section>` : ''}
${rows.length ? `<section id="all">
<h2>All problems</h2>
<div class="tools">
${filter('all', 'All', rows.length)}${filter('exploited', 'Used in attacks', kev)}${filter('malicious', 'Malicious', malicious)}${TIERS.map((t) => filter(t, t[0]!.toUpperCase() + t.slice(1), count(t))).join('')}${looked ? filter('nofix', 'No fix', rows.length - fixed) : ''}
<input id="q" type="search" placeholder="Search package, CVE or file" aria-label="Search package, CVE or file">
<span id="shown" class="muted small" role="status"></span>
</div>
<div class="scroll" tabindex="0" role="region" aria-label="All problems"><table>
<thead><tr><th scope="col">Priority</th><th scope="col">Problem</th><th scope="col">Package</th><th scope="col">Found in</th><th scope="col">Fixed in</th></tr></thead>
<tbody>
${rows.map(tableRow).join('\n')}
</tbody></table></div>
</section>` : ''}
<section id="not-checked">
<h2>What was not checked</h2>
${gaps.length ? `<p>These may contain problems this report does not show.</p>
<ul>${gaps.map((g) => `<li>${esc(g)}${fixText.get(g) ? `<br><span class="muted">${esc(fixText.get(g)!)}</span>` : ''}</li>`).join('\n')}</ul>` : '<p>Nothing was skipped: every package found was checked.</p>'}
</section>
<section>
<h2>How to read this</h2>
<p><b>Priority</b> combines how severe a problem is (CVSS), whether attackers already use it (CISA KEV), how likely that is (EPSS), and where your software runs.</p>
<p><b>No known problems does not mean safe.</b> A scanner only finds what has been published and what it can read.</p>
${(r.advisoryData ?? []).length ? `<p class="muted small">Data as of: ${r.advisoryData.map((d) => `${esc(d.source)} ${d.fetchedAt ? esc(time(d.fetchedAt)) : 'never loaded'}`).join('; ')}.</p>` : ''}
</section>
</main>
<script>${JS}</script>
</body>
</html>
`;
}
