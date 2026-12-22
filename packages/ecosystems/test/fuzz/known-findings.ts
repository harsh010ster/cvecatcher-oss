/**
 * Findings in readers WP-67 does not own (Wave 7 owners: WP-56 PyPI, WP-57 NuGet, WP-58 JVM, WP-59 npm formats,
 * WP-60 Go, WP-61 Swift/Pub/CRAN/Hackage; OCI has no Wave 7 owner). all-readers.fuzz.test.ts tolerates these
 * signatures; known-findings.fuzz.test.ts holds each minimised seed as a skipped test (FUZZ_KNOWN=1 runs them).
 * When an owner fixes one: delete the entry here; its seed test then runs unskipped and guards the fix.
 */
export interface KnownFinding {
  /** "<target>|<kind>|..." as harness.checkCase reports it. */
  signature: string;
  /** Other signatures the same defect shows up as (e.g. a crash on one run, a different error on the next). */
  also?: readonly string[];
  owner: string;
  summary: string;
  /** Minimised failing input. */
  seed: { path: string; content: () => string };
  /** The seed aborts the whole Node process (V8 fatal error): never run in-process, only with FUZZ_KNOWN_FATAL=1. */
  fatal?: boolean;
}

/**
 * Empty since the integrator's fixes of 2026-11-29: YAML nesting guard (npm/yaml-guard.ts) for pnpm, Pub and Hackage
 * (the process-abort seed included), a named ManifestParseError for Gradle catalogs, trimEnd() in the Dockerfile reader.
 * Their seeds now run unskipped in fixed-findings.fuzz.test.ts.
 */
export const KNOWN_FINDINGS: readonly KnownFinding[] = [];
