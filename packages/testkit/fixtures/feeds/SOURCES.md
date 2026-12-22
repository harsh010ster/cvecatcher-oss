# Feed snapshot provenance

Downloaded on 2026-11-28 from the public endpoints below, then trimmed. Regenerate only deliberately: tests and
other packages assert on these exact values.

| Dir | Source | Format | Trimming |
|---|---|---|---|
| `osv/` | `https://api.osv.dev/v1/vulns/{id}` (OSV data: CC-BY 4.0; GHSA-derived records CC-BY 4.0, Go vulndb CC-BY 4.0, OpenSSF malicious-packages Apache-2.0) | OSV schema 1.x | `credits` removed and "Credits" sections of `details` cut (personal names/emails). |
| `osv/modified_id/` | Built from the records above in the format of `https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/modified_id.csv` | `<modified>,<id>` newest first | Only the snapshot records. |
| `ghsa/` | GitHub REST global advisories (`GET /advisories/{ghsa_id}`, `GET /advisories?...`) | GitHub REST 2022-11-28 | Built from the GitHub-reviewed OSV records (same data, REST field names/ecosystem names), `credits` empty, references capped at 15. GHSA-hm6q-r2jc-cpqh is the GitHub-reviewed malware advisory for `lodahs`. |
| `nvd/` | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}` (public domain) | NVD CVE API 2.0 | Non-English descriptions dropped, references capped at 12, configurations limited to the relevant CPE nodes (plus one `AND` node for log4j). |
| `kev/` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (public domain) | KEV catalog JSON | Only CVE-2014-0160, CVE-2021-44228, CVE-2021-45046; `count` adjusted. CVE-2021-23337 and CVE-2023-32681 are deliberately absent (not in KEV). |
| `epss/epss-api.json` | `https://api.first.org/data/v1/epss?cve=CVE-2021-23337,CVE-2021-44228,CVE-2023-32681` | EPSS API v1 | none |
| `epss/epss_scores-2026-11-27.csv` | Same scores in the layout of the daily `epss_scores-YYYY-MM-DD.csv.gz` (decompressed) | CSV with `#model_version` header | Only the three fixture CVEs. |

Records: CVE-2021-23337 (lodash, GHSA-35jh-r3h4-6jhm), CVE-2021-44228 (log4j-core, GHSA-jfh8-c2jp-5v3q, KEV),
CVE-2023-32681 (requests, GHSA-j8r2-6x86-q33q), GO-2022-1059 / CVE-2022-32149 (golang.org/x/text, used by the
negative-case Go repo) and MAL-2025-25502 (malicious npm package `lodahs`).
