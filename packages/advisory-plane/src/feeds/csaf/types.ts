/**
 * The subset of CSAF 2.0 (OASIS, https://docs.oasis-open.org/csaf/csaf/v2.0/) this feed reads.
 * Every field is optional because vendor documents are untrusted input; the mapper validates.
 */

export interface CsafProductIdentificationHelper {
  cpe?: string;
  purl?: string;
}

export interface CsafFullProductName {
  name?: string;
  product_id?: string;
  product_identification_helper?: CsafProductIdentificationHelper;
}

export type CsafBranchCategory =
  | 'architecture' | 'host_name' | 'language' | 'legacy' | 'patch_level' | 'product_family' | 'product_name'
  | 'product_version' | 'product_version_range' | 'service_pack' | 'specification' | 'vendor';

export interface CsafBranch {
  category?: CsafBranchCategory | string;
  name?: string;
  product?: CsafFullProductName;
  branches?: CsafBranch[];
}

export interface CsafRelationship {
  category?: string;
  full_product_name?: CsafFullProductName;
  product_reference?: string;
  relates_to_product_reference?: string;
}

export interface CsafProductTree {
  branches?: CsafBranch[];
  full_product_names?: CsafFullProductName[];
  relationships?: CsafRelationship[];
}

export interface CsafNote {
  category?: string;
  text?: string;
  title?: string;
}

export interface CsafReference {
  category?: 'self' | 'external' | string;
  summary?: string;
  url?: string;
}

export interface CsafCvssV3 {
  version?: '3.0' | '3.1' | string;
  baseScore?: number;
  vectorString?: string;
}

export interface CsafProductStatus {
  first_affected?: string[];
  first_fixed?: string[];
  fixed?: string[];
  known_affected?: string[];
  known_not_affected?: string[];
  last_affected?: string[];
  recommended?: string[];
  under_investigation?: string[];
}

export interface CsafVulnerability {
  cve?: string;
  ids?: { system_name?: string; text?: string }[];
  title?: string;
  notes?: CsafNote[];
  references?: CsafReference[];
  release_date?: string;
  product_status?: CsafProductStatus;
  scores?: { cvss_v3?: CsafCvssV3; products?: string[] }[];
}

export interface CsafDocument {
  document?: {
    category?: string;
    csaf_version?: string;
    title?: string;
    lang?: string;
    distribution?: { tlp?: { label?: string } };
    notes?: CsafNote[];
    references?: CsafReference[];
    tracking?: {
      id?: string;
      status?: string;
      initial_release_date?: string;
      current_release_date?: string;
    };
  };
  product_tree?: CsafProductTree;
  vulnerabilities?: CsafVulnerability[];
}

/** provider-metadata.json (CSAF 2.0 section 7.1.7). */
export interface CsafProviderMetadata {
  canonical_url?: string;
  metadata_version?: string;
  role?: string;
  publisher?: { name?: string; namespace?: string; category?: string };
  distributions?: {
    directory_url?: string;
    rolie?: { feeds?: { url?: string; tlp_label?: string; summary?: string }[] };
  }[];
}

/** ROLIE feed (JSON) as published by CSAF trusted providers. */
export interface RolieFeed {
  feed?: {
    id?: string;
    updated?: string;
    entry?: {
      id?: string;
      updated?: string;
      content?: { src?: string; type?: string };
      link?: { rel?: string; href?: string }[];
    }[];
  };
}
