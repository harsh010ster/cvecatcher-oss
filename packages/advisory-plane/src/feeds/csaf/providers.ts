/** CSAF trusted providers read by default. URLs verified against the live provider-metadata.json files (2026-11). */

export interface CsafProviderConfig {
  /** Stable short name, used in logs. */
  name: string;
  /** URL of the provider's provider-metadata.json (CSAF 2.0 section 7.1.7). */
  metadataUrl: string;
  /**
   * Only distributions (ROLIE feed URLs or directory_url) starting with one of these prefixes are read.
   * Omit to read every public (TLP:WHITE / TLP:CLEAR) distribution the provider lists.
   */
  distributions?: string[];
  /** See CsafMapOptions.synthesizeCpe. Default false. */
  synthesizeCpe?: boolean;
}

export const DEFAULT_CSAF_PROVIDERS: readonly CsafProviderConfig[] = [
  {
    // https://www.redhat.com/.well-known/csaf/provider-metadata.json redirects here. Two directory
    // distributions: advisories/ (RHSA errata, one document per erratum) and vex/ (one cumulative
    // document per CVE covering every product). VEX alone gives the complete per-CVE product status,
    // so the errata directory is not read by default.
    name: 'redhat',
    metadataUrl: 'https://security.access.redhat.com/data/csaf/v2/provider-metadata.json',
    distributions: ['https://security.access.redhat.com/data/csaf/v2/vex/'],
  },
  {
    // Directory distribution https://www.cisco.com/.well-known/csaf/ with changes.csv.
    name: 'cisco',
    metadataUrl: 'https://www.cisco.com/.well-known/csaf/provider-metadata.json',
  },
  {
    // ROLIE feed https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json.
    name: 'siemens',
    metadataUrl: 'https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json',
  },
];
