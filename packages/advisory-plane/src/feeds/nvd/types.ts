/** Subset of the NVD CVE API 2.0 response schema that the feed reads. */
export interface NvdCpeMatch {
  vulnerable: boolean;
  criteria: string;
  matchCriteriaId?: string;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
}

export interface NvdNode {
  operator?: 'OR' | 'AND';
  negate?: boolean;
  cpeMatch?: NvdCpeMatch[];
}

export interface NvdConfiguration {
  operator?: 'OR' | 'AND';
  negate?: boolean;
  nodes?: NvdNode[];
}

export interface NvdCvssMetric {
  source?: string;
  type?: 'Primary' | 'Secondary';
  cvssData: { version: string; vectorString: string; baseScore: number };
}

export interface NvdCve {
  id: string;
  published: string;
  lastModified: string;
  vulnStatus?: string;
  descriptions?: { lang: string; value: string }[];
  metrics?: {
    cvssMetricV40?: NvdCvssMetric[];
    cvssMetricV31?: NvdCvssMetric[];
    cvssMetricV30?: NvdCvssMetric[];
    cvssMetricV2?: NvdCvssMetric[];
  };
  configurations?: NvdConfiguration[];
  references?: { url: string; source?: string; tags?: string[] }[];
  cisaExploitAdd?: string;
  cisaActionDue?: string;
}

export interface NvdCveResponse {
  resultsPerPage: number;
  startIndex: number;
  totalResults: number;
  timestamp?: string;
  vulnerabilities: { cve: NvdCve }[];
}
