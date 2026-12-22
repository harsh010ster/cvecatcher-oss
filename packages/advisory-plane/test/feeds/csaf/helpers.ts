import { readFileSync } from 'node:fs';
import type { CsafDocument } from '../../../src/feeds/csaf/index.js';

const DIR = new URL('./fixtures/', import.meta.url);

export function fixture(name: string): string {
  return readFileSync(new URL(name, DIR), 'utf8');
}

export function csafFixture(name: string): CsafDocument {
  return JSON.parse(fixture(name)) as CsafDocument;
}

export const URLS = {
  redhatMeta: 'https://security.access.redhat.com/data/csaf/v2/provider-metadata.json',
  redhatVexDir: 'https://security.access.redhat.com/data/csaf/v2/vex/',
  redhatVexChanges: 'https://security.access.redhat.com/data/csaf/v2/vex/changes.csv',
  redhatVexDoc: 'https://security.access.redhat.com/data/csaf/v2/vex/2026/cve-2026-0001.json',
  ciscoMeta: 'https://www.cisco.com/.well-known/csaf/provider-metadata.json',
  ciscoChanges: 'https://www.cisco.com/.well-known/csaf/changes.csv',
  ciscoDoc: 'https://www.cisco.com/.well-known/csaf/2026/cisco-sa-nginx-nov-2026-e8jska2s.json',
  ciscoMissing: 'https://www.cisco.com/.well-known/csaf/2026/cisco-sa-missing.json',
  siemensMeta: 'https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json',
  siemensFeed: 'https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json',
  siemensDoc: 'https://cert-portal.siemens.com/productcert/csaf/ssa-443410.json',
} as const;

/** Recordings for the three default providers, captured from the live endpoints (documents trimmed where noted in README). */
export function defaultRecordings(): Record<string, { status?: number; body: string | object }> {
  return {
    [`GET ${URLS.redhatMeta}`]: { body: fixture('redhat-provider-metadata.json') },
    [`GET ${URLS.redhatVexChanges}`]: { body: fixture('redhat-vex-changes.csv') },
    [`GET ${URLS.redhatVexDoc}`]: { body: fixture('cve-2026-0001.json') },
    [`GET ${URLS.ciscoMeta}`]: { body: fixture('cisco-provider-metadata.json') },
    [`GET ${URLS.ciscoChanges}`]: { body: fixture('cisco-changes.csv') },
    [`GET ${URLS.ciscoDoc}`]: { body: fixture('cisco-sa-nginx-nov-2026-e8jska2s.json') },
    [`GET ${URLS.ciscoMissing}`]: { status: 404, body: 'not found' },
    [`GET ${URLS.siemensMeta}`]: { body: fixture('siemens-provider-metadata.json') },
    [`GET ${URLS.siemensFeed}`]: { body: fixture('siemens-feed-tlp-white.json') },
    [`GET ${URLS.siemensDoc}`]: { body: fixture('ssa-443410.json') },
  };
}
