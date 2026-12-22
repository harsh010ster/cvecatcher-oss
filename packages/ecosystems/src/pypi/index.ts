// PyPI adapter.
export { PypiAdapter, type PypiAdapterOptions, type PypiProjectJson } from './adapter.js';
export {
  parsePypiManifest, parsePypiManifestWithFiles, parseRequirementsTxt, isDevRequirementsFile, parsePep508, normalizePypiName, isRequirementsFile,
  pinnedVersion, type Pep508Requirement,
} from './manifest.js';
// Compiled requirements (# via), -r/-c includes, PEP 440 specifier checks.
export { analyzeRequirements, type RequirementsAnalysis } from './requirements.js';
export { parsePep440, comparePep440, satisfiesPep440 } from './pep508.js';
export { parseToml, TomlError, type TomlTable, type TomlValue } from './toml.js';
// Lockfile importers (direct from the project, scope from groups, provenance).
export { parsePypiLockfile, declaredPythonDeps, pypiLockfileManifest, PYPI_LOCKFILE_NAMES } from './lockfiles.js';
// PEP 751 pylock.toml.
export { parsePylock, isPylockFile, isPypiLockfile, pylockMarkerScope } from './lockfiles.js';
// Named coverage gaps for reader-first PyPI inventory (ranges, VCS/URL, local/editable, projects without a lock).
export {
  pypiCoverageGaps, requirementsGaps, requirementsTransitiveGap, pypiLockfileGaps, pythonProjectGaps, pythonProjectDependencyCount, PYTHON_PROJECT_MANIFEST,
  PYTHON_LOCKFILE_NAMES,
} from './gaps.js';
export { scanRequirements, type SkippedRequirement } from './requirements.js';
// Incomplete requirements locks (direct-only coverage).
export { isCompleteRequirementsLock, hasCompiledSibling, PYPI_INCOMPLETE_LOCK_CONFIGURATION } from './requirements.js';
