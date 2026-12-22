/**
 * Audit export links. The WP-115 stat dashboard that lived here ("fix first", progress, top upgrades) was removed with
 * the rule ("no ranking, just show what we found"); /reports is now the list of saved scan
 * reports (views/scanReports.ts).
 */
import { h } from '../dom.js';
import type { AppContext } from '../ui.js';
import { scanReportsPath } from './scanReports.js';

/** Where the audit export's "Back" goes: the saved reports (of one repository). */
export const reportsPath = (repo?: string): string => scanReportsPath(repo);
export const auditPath = (repo?: string): string => (repo ? `/reports/audit?repo=${encodeURIComponent(repo)}` : '/reports/audit');

/**
 * Audit export for every workspace; exports and compliance stay hidden while the `comply` flag is off.
 */
export const auditExportAvailable = (ctx: Pick<AppContext, 'flags'>): boolean => ctx.flags.comply === true;

/** The "Audit export" button, or nothing while exports are hidden. */
export function auditExportLink(ctx: Pick<AppContext, 'entitled' | 'flags'>, repo?: string, cls = 'button'): HTMLElement | null {
  if (!auditExportAvailable(ctx)) return null;
  return h('a', { class: cls, href: auditPath(repo) }, 'Audit export');
}
