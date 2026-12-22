/**
 * Low-cardinality host classes for metering labels. Only the host is looked at: paths, query strings, package and
 * repository names never reach a label.
 */
const HOST_CLASSES: readonly (readonly [RegExp, string])[] = [
  [/^registry\.npmjs\.org$/, 'registry.npm'],
  [/^registry\.yarnpkg\.com$/, 'registry.npm'],
  [/^pypi\.org$/, 'registry.pypi'],
  [/^files\.pythonhosted\.org$/, 'registry.pypi'],
  [/^(repo1\.maven\.org|repo\.maven\.apache\.org|central\.sonatype\.com|search\.maven\.org)$/, 'registry.maven'],
  [/^repo\.clojars\.org$/, 'registry.clojars'],
  [/^(index\.crates\.io|crates\.io|static\.crates\.io)$/, 'registry.crates'],
  [/^rubygems\.org$/, 'registry.rubygems'],
  [/^(repo\.packagist\.org|packagist\.org)$/, 'registry.packagist'],
  [/^(api\.nuget\.org|azuresearch-[a-z]+\.nuget\.org)$/, 'registry.nuget'],
  [/^(hex\.pm|repo\.hex\.pm)$/, 'registry.hex'],
  [/^(proxy\.golang\.org|sum\.golang\.org)$/, 'registry.go'],
  [/^pub\.dev$/, 'registry.pub'],
  [/^(crandb\.r-pkg\.org|cran\.r-project\.org|cloud\.r-project\.org)$/, 'registry.cran'],
  [/^hackage\.haskell\.org$/, 'registry.hackage'],
  [/^(swiftpackageindex\.com)$/, 'registry.swift'],
  [/^api\.deps\.dev$/, 'depsdev.api'],
  [/^(api\.osv\.dev|osv-vulnerabilities\.storage\.googleapis\.com)$/, 'osv.api'],
  [/^api\.github\.com$/, 'github.api'],
  [/^(github\.com|codeload\.github\.com|objects\.githubusercontent\.com|raw\.githubusercontent\.com)$/, 'github.web'],
  [/^(services\.nvd\.nist\.gov|nvd\.nist\.gov)$/, 'nvd.api'],
  [/^www\.cisa\.gov$/, 'cisa.kev'],
  [/^epss\.(empiricalsecurity\.com|cyentia\.com)$/, 'epss.feed'],
  [/^api\.anthropic\.com$/, 'ai.anthropic'],
  [/(^|\.)slack\.com$/, 'slack.api'],
  [/(^|\.)atlassian\.net$/, 'jira.api'],
];

/** Host class of a URL ("registry.npm", "github.api", ...); "other" for anything unknown or unparsable. */
export function hostClass(url: string): string {
  let host: string;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return 'invalid';
  }
  for (const [re, cls] of HOST_CLASSES) if (re.test(host)) return cls;
  return 'other';
}
