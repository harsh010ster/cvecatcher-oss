/** Shared by golden-images.test.ts and image.test.ts: the hermetic HTTP side of an image scan. */
import { gzipSync } from 'node:zlib';
import type { HttpClient } from '@cvecatcher/contracts';

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';

/** Fixed, empty enrichment catalogs; everything else is "not found" (the OSV dumps come from the mirror). */
export const goldenImageHttp: HttpClient = {
  async request(req) {
    if (req.url === KEV_URL) return { status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ dateReleased: '2026-11-28T00:00:00.000Z', vulnerabilities: [] })) };
    if (req.url === EPSS_URL) return { status: 200, headers: {}, body: gzipSync('#model_version:v2026.06.15,score_date:2026-11-28T00:00:00Z\ncve,epss,percentile\n') };
    return { status: 404, headers: {}, body: new Uint8Array() };
  },
};
