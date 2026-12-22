/**
 * /exports: every file a workspace can download in one place, with one plain sentence on what each is for.
 * Open to every workspace: no plan or product is needed, only a role that may export. A download
 * that fails shows a plain message under its own button.
 *
 * Files: audit log, findings spreadsheet, software parts list (SBOM) per repository and as a zip of all repositories,
 * vulnerability statements (VEX), EU Cyber Resilience Act report draft per repository.
 */
import type { DownloadedFile, ExportRequest, Repo } from '../../api/types.js';
import { fill, h } from '../dom.js';
import { busy, errorPage, errorSlot, field, loading, pageHeader, select, type AppContext } from '../ui.js';
import { browserDownload, type Downloader } from './audit.js';

const FORMATS: readonly (readonly [string, string])[] = [
  ['cyclonedx', 'CycloneDX'],
  ['spdx', 'SPDX'],
];

export async function showExports(ctx: AppContext, el: HTMLElement, download: Downloader = browserDownload): Promise<void> {
  fill(el, pageHeader('Exports', 'Files to download for auditors, customers and your own records.'), loading());
  let repos: Repo[];
  try {
    repos = (await ctx.api.listRepos()).items;
  } catch (e) {
    if (ctx.alive()) fill(el, pageHeader('Exports'), errorPage('Could not load your repositories', e));
    return;
  }
  if (!ctx.alive()) return;

  /** One download button: runs the request, saves the file, says so; a failure appears under the button. */
  const action = (label: string, request: () => ExportRequest, done: string) => {
    const err = errorSlot();
    const btn = h('button', { type: 'button', class: 'button primary' }, label);
    btn.addEventListener('click', () => {
      err.clear();
      void busy(btn, 'Preparing…', async () => {
        try {
          const f: DownloadedFile = await ctx.api.downloadExport(request());
          download(f.name, f.type, f.data);
          ctx.announce(done);
        } catch (e) {
          err.show(e);
        }
      });
    });
    return { btn, err };
  };

  const card = (id: string, title: string, why: string, ...body: (Node | null)[]) =>
    h('section', { class: 'panel export-card', 'aria-labelledby': id }, h('h2', { id }, title), h('p', null, why), ...body);

  const repoSelect = (name: string) => {
    const s = select(name, repos.map((r) => [r.id, r.ref] as const));
    s.disabled = repos.length === 0;
    return s;
  };
  const noRepos = repos.length === 0 ? h('p', { class: 'hint' }, 'Add a repository first, then this file can be made.') : null;

  const audit = action('Download audit log', () => ({ kind: 'audit-log' }), 'Downloaded the audit log.');
  const findings = action('Download spreadsheet', () => ({ kind: 'findings' }), 'Downloaded the findings spreadsheet.');
  const vex = action('Download vulnerability statements', () => ({ kind: 'vex' }), 'Downloaded the vulnerability statements.');

  const sbomRepo = repoSelect('sbom-repo');
  const sbomFormat = select('sbom-format', FORMATS, 'cyclonedx');
  const fmt = () => sbomFormat.value as 'cyclonedx' | 'spdx';
  const sbomOne = action('Download for this repository', () => ({ kind: 'sbom', repo: sbomRepo.value, format: fmt() }), 'Downloaded the software parts list.');
  const sbomAll = action('Download all repositories (zip)', () => ({ kind: 'sbom-zip', format: fmt() }), 'Downloaded the software parts lists as a zip.');
  sbomOne.btn.disabled = repos.length === 0;
  sbomAll.btn.className = 'button';

  const craRepo = repoSelect('cra-repo');
  const text = (name: string, autocomplete = 'off') => h('input', { type: 'text', name, autocomplete, required: true }) as HTMLInputElement;
  const maker = text('manufacturerName', 'organization');
  const country = text('mainEstablishment', 'country');
  country.maxLength = 2;
  country.placeholder = 'DE';
  const contact = text('contactPoint');
  const product = text('productName');
  const cra = action('Download report draft', () => ({ kind: 'cra', repo: craRepo.value, manufacturerName: maker.value.trim(), mainEstablishment: country.value.trim().toUpperCase(), contactPoint: contact.value.trim(), productName: product.value.trim() }), 'Downloaded the report draft.');
  cra.btn.disabled = repos.length === 0;
  // Do not send an empty form: say what is missing next to the button instead of letting the api answer 400.
  const missing = h('p', { class: 'form-status', role: 'status', 'aria-live': 'polite' });
  cra.btn.addEventListener(
    'click',
    (ev) => {
      const empty = [maker, country, contact, product].some((i) => !i.value.trim());
      missing.textContent = empty ? 'Fill in all four fields first.' : country.value.trim().length !== 2 ? 'The country is a two-letter code, for example DE.' : '';
      if (missing.textContent) ev.stopImmediatePropagation();
    },
    true,
  );

  fill(
    el,
    pageHeader('Exports', 'Files to download for auditors, customers and your own records. They are made when you click, from your latest scans.'),
    h(
      'div',
      { class: 'export-list' },
      card('exp-audit', 'Audit log', 'Who did what in your workspace, in order, for auditors. If anyone changed the log afterwards, the file shows it (JSON Lines).', audit.btn, audit.err.el),
      card('exp-findings', 'Findings export', 'A spreadsheet of all your findings: open, fixed and snoozed, with priority and due dates (CSV).', findings.btn, findings.err.el),
      card(
        'exp-sbom',
        'Software parts list',
        'Everything each repository is built from, for customers who ask what is inside your software (SBOM, CycloneDX or SPDX).',
        noRepos,
        field('Repository', sbomRepo),
        field('Format', sbomFormat),
        h('div', { class: 'button-row' }, sbomOne.btn, sbomAll.btn),
        sbomOne.err.el,
        sbomAll.err.el,
      ),
      card('exp-vex', 'Vulnerability statements', 'For each known vulnerability, whether it affects your software, so customers can skip the ones that do not (VEX).', vex.btn, vex.err.el),
      card(
        'exp-cra',
        'EU Cyber Resilience Act report draft',
        'A starting point for the technical file the EU law asks for: parts list, known vulnerabilities and what is still unknown. It is a draft; have someone responsible read it before use (CRA).',
        noRepos,
        field('Repository', craRepo),
        field('Company name', maker),
        field('Country of main office', country, 'Two letters, for example DE.'),
        field('Contact for security reports', contact, 'An email address or web page.'),
        field('Product name', product),
        cra.btn,
        missing,
        cra.err.el,
      ),
    ),
  );
}
